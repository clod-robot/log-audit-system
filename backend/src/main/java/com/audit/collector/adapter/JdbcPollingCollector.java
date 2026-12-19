package com.audit.collector.adapter;

import com.audit.collector.core.CollectStatsService;
import com.audit.collector.core.DatasourceConfigParser;
import com.audit.collector.core.JdbcConfigGuard;
import com.audit.collector.core.IngestPipeline;
import com.audit.collector.core.LogNormalizer;
import com.audit.collector.entity.CollectDatasource;
import com.audit.collector.model.CollectProtocol;
import com.audit.collector.model.NormalizedLogEvent;
import com.fasterxml.jackson.databind.JsonNode;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * ODBC/JDBC 轮询采集：按水位列增量拉取数据库/中间件/业务系统的审计表。
 * <p>
 * 说明：JDK21 已移除 JDBC-ODBC 桥，ODBC 数据源需通过厂商 Type-4 JDBC 驱动接入；
 * 这里支持任意标准 JDBC 驱动（MySQL/PostgreSQL/Oracle/SQLServer/达梦/人大金仓等），
 * 连接串与驱动类均由数据源配置提供，采集核心不绑定具体数据库。
 */
@Slf4j
@Component
public class JdbcPollingCollector extends AbstractPollingAdapter {

    /** 水位（增量列最大值），key=datasourceId */
    private final Map<Long, String> watermarks = new ConcurrentHashMap<>();

    public JdbcPollingCollector(IngestPipeline pipeline, CollectStatsService statsService,
                                DatasourceConfigParser configParser) {
        super(pipeline, statsService, configParser);
    }

    @Override
    public Set<CollectProtocol> protocols() {
        return EnumSet.of(CollectProtocol.JDBC);
    }

    @Override
    protected String protocolName() {
        return "JDBC";
    }

    @Override
    protected int defaultIntervalSec() {
        return 30;
    }

    @Override
    protected void poll(CollectDatasource ds, JsonNode cfg) throws Exception {
        String url = DatasourceConfigParser.text(cfg, "url", null);
        if (url == null) {
            throw new IllegalArgumentException("缺少 JDBC url 配置");
        }
        String driver = DatasourceConfigParser.text(cfg, "driver", null);
        // 安全修复：仅允许白名单数据库协议与驱动，拒绝 autoDeserialize 等 JDBC 反序列化 RCE 参数
        JdbcConfigGuard.validate(url, driver);
        if (driver != null) {
            Class<?> driverType = Class.forName(driver.trim());
            if (!java.sql.Driver.class.isAssignableFrom(driverType)) {
                throw new IllegalArgumentException("driver 未实现 java.sql.Driver: " + driver);
            }
        }
        String user = DatasourceConfigParser.text(cfg, "user", "");
        String password = DatasourceConfigParser.text(cfg, "password", "");
        String baseQuery = DatasourceConfigParser.text(cfg, "query", null);
        if (baseQuery == null || baseQuery.isBlank()) {
            throw new IllegalArgumentException("缺少增量查询语句 query");
        }
        String wmColumn = DatasourceConfigParser.text(cfg, "watermarkColumn", null);
        // 安全修复：水位列名会拼进 SQL，必须是合法标识符，防止注入外部采集库
        if (wmColumn != null && !wmColumn.matches("[A-Za-z_][A-Za-z0-9_]{0,63}")) {
            throw new IllegalArgumentException("watermarkColumn 仅允许字母/数字/下划线，且不能以数字开头");
        }
        int batchSize = Math.max(1, Math.min(DatasourceConfigParser.integer(cfg, "batchSize", 500), 5000));
        String last = watermarks.get(ds.getId());
        if (last == null) {
            last = DatasourceConfigParser.text(cfg, "startWatermark", null);
        }

        String sql = baseQuery;
        boolean hasParam = wmColumn != null && last != null;
        if (hasParam) {
            String lower = baseQuery.toLowerCase();
            int orderIdx = lower.indexOf(" order by ");
            String body = orderIdx > 0 ? baseQuery.substring(0, orderIdx) : baseQuery;
            String tail = orderIdx > 0 ? baseQuery.substring(orderIdx) : "";
            String connector = body.toLowerCase().contains(" where ") ? " AND " : " WHERE ";
            sql = body + connector + wmColumn + " > ? " + tail;
        }

        DriverManager.setLoginTimeout(Math.max(5, DatasourceConfigParser.integer(cfg, "connectTimeoutSec", 10)));
        try (Connection conn = DriverManager.getConnection(url, user, password);
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setQueryTimeout(Math.max(5, DatasourceConfigParser.integer(cfg, "queryTimeoutSec", 30)));
            ps.setMaxRows(batchSize);
            if (hasParam) {
                ps.setString(1, last);
            }
            try (ResultSet rs = ps.executeQuery()) {
                ResultSetMetaData meta = rs.getMetaData();
                int cols = meta.getColumnCount();
                int rowCount = 0;
                String maxWatermark = last;
                while (rs.next()) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    StringBuilder raw = new StringBuilder();
                    for (int i = 1; i <= cols; i++) {
                        String name = meta.getColumnLabel(i);
                        Object val = rs.getObject(i);
                        row.put(name, val);
                        if (raw.length() < 8000) {
                            raw.append(name).append('=').append(val).append(' ');
                        }
                    }
                    NormalizedLogEvent ev = LogNormalizer.fromMap(row, ds, ds.getHost(), raw.toString().trim());
                    if (ev != null) {
                        pipeline.ingest(ev, ds.getId());
                        rowCount++;
                    }
                    if (wmColumn != null) {
                        Object wmVal = row.get(wmColumn);
                        if (wmVal != null) {
                            String s = String.valueOf(wmVal);
                            if (maxWatermark == null || greater(s, maxWatermark)) {
                                maxWatermark = s;
                            }
                        }
                    }
                }
                if (maxWatermark != null) {
                    watermarks.put(ds.getId(), maxWatermark);
                }
                if (rowCount > 0) {
                    log.debug("JDBC 数据源[{}] 本次增量 {} 条", ds.getSourceName(), rowCount);
                }
            }
        }
    }

    /** 水位比较：数值列按数值比较，日期/字符串按字典序（ISO 格式可正确排序） */
    private static boolean greater(String a, String b) {
        try {
            // 大整数（如雪花 ID）用 double 会丢失精度导致水位停滞、日志重复入库
            return new java.math.BigDecimal(a).compareTo(new java.math.BigDecimal(b)) > 0;
        } catch (NumberFormatException e) {
            return a.compareTo(b) > 0;
        }
    }
}
