package com.audit.report;

import com.audit.entity.CustomReport;
import com.audit.mapper.CustomReportMapper;
import com.audit.security.DataScopeHelper;
import com.audit.security.ScopeSql;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

/**
 * 自定义报表服务：数据源/分组维度/指标/过滤条件全部走白名单映射，
 * SQL 由受控列名拼接 + 参数绑定生成，用户输入不参与列名构造。
 */
@Service
@RequiredArgsConstructor
public class CustomReportService {

    private final CustomReportMapper mapper;
    private final JdbcTemplate jdbc;
    /** 分级分权数据面：报表执行按登录用户数据范围收敛 */
    private final DataScopeHelper dataScopeHelper;
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final DateTimeFormatter DF = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    /** 数据源 -> (前端字段名 -> 数据库列名)，仅白名单字段可用于分组/过滤 */
    static final Map<String, Map<String, String>> FIELDS = Map.of(
            "audit_log", Map.ofEntries(
                    Map.entry("eventName", "event_name"), Map.entry("eventCategory", "event_category"),
                    Map.entry("sourceIp", "source_ip"), Map.entry("destIp", "dest_ip"),
                    Map.entry("userName", "user_name"), Map.entry("hostName", "host_name"),
                    Map.entry("threatLevel", "threat_level"), Map.entry("vendor", "vendor"),
                    Map.entry("product", "product"), Map.entry("logType", "log_type"),
                    Map.entry("protocol", "protocol"), Map.entry("parseStatus", "parse_status")),
            "alert_event", Map.ofEntries(
                    Map.entry("alertTitle", "alert_title"), Map.entry("alertType", "alert_type"),
                    Map.entry("threatLevel", "threat_level"), Map.entry("ruleName", "rule_name"),
                    Map.entry("sourceIp", "source_ip"), Map.entry("destIp", "dest_ip"),
                    Map.entry("userName", "user_name"), Map.entry("assetName", "asset_name"),
                    Map.entry("status", "status")));

    static final Map<String, String> METRICS = Map.of(
            "count", "COUNT(*)",
            "sumRisk", "SUM(COALESCE(risk_score,0))",
            "avgRisk", "ROUND(AVG(COALESCE(risk_score,0)),1)",
            "maxRisk", "MAX(COALESCE(risk_score,0))",
            "distinctUser", "COUNT(DISTINCT user_name)",
            "distinctSource", "COUNT(DISTINCT source_ip)");
    static final Map<String, String> METRIC_NAMES = Map.of(
            "count", "数量", "sumRisk", "风险分合计", "avgRisk", "平均风险分",
            "maxRisk", "最高风险分", "distinctUser", "账号数", "distinctSource", "来源数");

    /** 可用字段与指标字典 */
    public Map<String, Object> dictionary() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("datasources", List.of(Map.of("value", "audit_log", "label", "审计日志"),
                Map.of("value", "alert_event", "label", "安全告警")));
        out.put("fields", FIELDS);
        out.put("metrics", METRIC_NAMES);
        out.put("charts", List.of("bar", "line", "pie", "table"));
        return out;
    }

    /** 保存/更新自定义报表 */
    public CustomReport save(CustomReport input, String user) {
        validate(input);
        if (input.getId() == null) {
            input.setCreatedBy(user == null ? "system" : user);
            input.setEnabled(1);
            mapper.insert(input);
        } else {
            mapper.updateById(input);
        }
        return input;
    }

    public List<CustomReport> list(String keyword) {
        String kw = keyword == null || keyword.isBlank()
                ? null : (keyword.length() > 64 ? keyword.substring(0, 64) : keyword);
        return mapper.selectListFiltered(kw);
    }

    public void toggle(Long id, int enabled) {
        CustomReport r = mapper.selectById(id);
        if (r != null) {
            r.setEnabled(enabled);
            mapper.updateById(r);
        }
    }

    public void remove(Long id) {
        mapper.deleteById(id);
    }

    /** 预览执行自定义报表 */
    public Map<String, Object> run(CustomReport def) {
        validate(def);
        long t0 = System.currentTimeMillis();
        String ds = def.getDatasource();
        String timeCol = "audit_log".equals(ds) ? "log_time" : "event_time";
        Map<String, String> fields = FIELDS.get(ds);

        List<String> dims = strings(def.getDimensionsJson());
        List<String> metrics = strings(def.getMetricsJson());
        if (metrics.isEmpty()) metrics = List.of("count");
        Map<String, Object> filters = maps(def.getFiltersJson());

        StringBuilder sql = new StringBuilder("SELECT ");
        List<Object> args = new ArrayList<>();
        List<String> columns = new ArrayList<>();
        for (String d : dims) {
            String col = fields.get(d);
            if (col == null) continue;
            sql.append(col).append(" AS `").append(d).append("`, ");
            columns.add(d);
        }
        for (String m : metrics) {
            String expr = METRICS.get(m);
            if (expr == null) continue;
            sql.append(expr).append(" AS `").append(m).append("`, ");
            columns.add(m);
        }
        if (columns.isEmpty()) throw new IllegalArgumentException("至少需要选择一个分组维度或指标");
        sql.setLength(sql.length() - 2);
        sql.append(" FROM ").append(ds).append(" WHERE deleted=0");

        // 分级分权数据面：与列表/报表共用同一套范围口径（参数绑定，不拼用户输入）。
        // 修复 P0-4/P0-5：alert_event 对 NODE 完全不过滤会越权，
        // 与“未归属默认不可见”策略相悖，这里统一交给 ScopeSql 生成片段。
        List<Object> scopeArgs = new ArrayList<>();
        sql.append(ScopeSql.of(dataScopeHelper.current(), scopeArgs, "audit_log".equals(ds)));
        args.addAll(scopeArgs);

        String start = str(filters.get("startTime")), end = str(filters.get("endTime"));
        LocalDateTime s = parse(start, false), e = parse(end, true);
        if (s != null) { sql.append(" AND ").append(timeCol).append(">=?"); args.add(Timestamp.valueOf(s)); }
        if (e != null) { sql.append(" AND ").append(timeCol).append("<=?"); args.add(Timestamp.valueOf(e)); }
        for (Map.Entry<String, Object> f : filters.entrySet()) {
            String key = f.getKey();
            if (key.equals("startTime") || key.equals("endTime") || key.equals("keyword")) continue;
            String col = fields.get(key);
            if (col == null || f.getValue() == null || str(f.getValue()).isBlank()) continue;
            sql.append(" AND ").append(col).append("=?");
            args.add(str(f.getValue()));
        }
        String kw = str(filters.get("keyword"));
        if (!kw.isBlank()) {
            String likeCol = "audit_log".equals(ds) ? "raw_message" : "alert_title";
            sql.append(" AND ").append(likeCol).append(" LIKE CONCAT('%',?,'%')");
            args.add(kw.length() > 128 ? kw.substring(0, 128) : kw);
        }
        if (!dims.isEmpty()) {
            sql.append(" GROUP BY ");
            List<String> groupCols = new ArrayList<>();
            for (String d : dims) {
                String col = fields.get(d);
                if (col != null) groupCols.add(col);
            }
            sql.append(String.join(",", groupCols.isEmpty() ? List.of("1") : groupCols));
        }
        sql.append(" ORDER BY `").append(metrics.isEmpty() ? "count" : metrics.get(0)).append("` DESC LIMIT 500");

        List<Map<String, Object>> rows = jdbc.queryForList(sql.toString(), args.toArray());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("columns", columns);
        out.put("columnNames", columns.stream().map(c -> METRIC_NAMES.getOrDefault(c, c)).toList());
        out.put("rows", rows);
        out.put("total", rows.size());
        // 安全修复：不再把后端 SQL 语句返回给前端（信息泄露，辅助攻击者了解表结构与过滤逻辑）
        out.put("elapsedMs", System.currentTimeMillis() - t0);
        return out;
    }

    /** 取证导出：UTF-8 BOM CSV，Excel 直接打开 */
    public byte[] exportCsv(CustomReport def) {
        Map<String, Object> result = run(def);
        @SuppressWarnings("unchecked")
        List<String> columns = (List<String>) result.get("columns");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> rows = (List<Map<String, Object>>) result.get("rows");
        StringBuilder sb = new StringBuilder();
        sb.append(String.join(",", columns)).append('\n');
        for (Map<String, Object> row : rows) {
            List<String> cells = new ArrayList<>();
            for (String c : columns) cells.add(csv(row.get(c)));
            sb.append(String.join(",", cells)).append('\n');
        }
        byte[] body = sb.toString().getBytes(StandardCharsets.UTF_8);
        byte[] bom = {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF};
        byte[] out = new byte[bom.length + body.length];
        System.arraycopy(bom, 0, out, 0, bom.length);
        System.arraycopy(body, 0, out, bom.length, body.length);
        return out;
    }

    private static void validate(CustomReport r) {
        if (r == null || r.getReportName() == null || r.getReportName().isBlank())
            throw new IllegalArgumentException("报表名称不能为空");
        String ds = r.getDatasource();
        if (!FIELDS.containsKey(ds)) throw new IllegalArgumentException("数据源仅支持 audit_log / alert_event");
        for (String d : strings(r.getDimensionsJson())) {
            if (!FIELDS.get(ds).containsKey(d)) throw new IllegalArgumentException("非法分组维度：" + d);
        }
        for (String m : strings(r.getMetricsJson())) {
            if (!METRICS.containsKey(m)) throw new IllegalArgumentException("非法指标：" + m);
        }
        for (String k : maps(r.getFiltersJson()).keySet()) {
            if (k.equals("startTime") || k.equals("endTime") || k.equals("keyword")) continue;
            if (!FIELDS.get(ds).containsKey(k)) throw new IllegalArgumentException("非法过滤字段：" + k);
        }
    }

    private static List<String> strings(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            List<String> l = JSON.readValue(json, new TypeReference<>() {});
            return l == null ? List.of() : l;
        } catch (Exception e) { return List.of(); }
    }

    private static Map<String, Object> maps(String json) {
        if (json == null || json.isBlank()) return Map.of();
        try {
            Map<String, Object> m = JSON.readValue(json, new TypeReference<>() {});
            return m == null ? Map.of() : m;
        } catch (Exception e) { return Map.of(); }
    }

    private static LocalDateTime parse(String value, boolean endOfDay) {
        if (value == null || value.isBlank()) return null;
        try {
            String v = value.trim().replace('T', ' ');
            if (v.length() == 10) {
                LocalDate d = LocalDate.parse(v);
                return endOfDay ? d.atTime(23, 59, 59) : d.atStartOfDay();
            }
            return LocalDateTime.parse(v, DF);
        } catch (Exception e) { return null; }
    }

    private static String str(Object o) { return o == null ? "" : String.valueOf(o); }

    private static String csv(Object o) {
        String s = str(o).replace("\"", "\"\"").replaceAll("[\\r\\n]+", " ");
        // 安全修复：CSV 公式注入防护（同 ForensicService），防止 Excel/WPS 将 = + - @ 开头内容当公式执行
        String trimmed = s.stripLeading();
        if (!trimmed.isEmpty() && "=+-@\t\r".indexOf(trimmed.charAt(0)) >= 0) {
            s = "'" + s;
        }
        if (s.length() > 32767) s = s.substring(0, 32767);
        return "\"" + s + "\"";
    }
}
