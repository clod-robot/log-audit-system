package com.audit.analyze.forensic;

import com.audit.entity.AuditLog;
import com.audit.entity.ForensicQuery;
import com.audit.mapper.AuditLogMapper;
import com.audit.mapper.ForensicQueryMapper;
import com.audit.query.AuditLogQuery;
import com.audit.security.DataScopeHelper;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

/**
 * 事件溯源调查服务
 * <p>
 * 日志原文永久保留（audit_log.raw_message / extra_json），检索能力：
 * - 基础字段：时间范围、源/目的地址、账号、主机、事件类型、等级、厂商、解析状态等
 * - 200+ 扩展维度：extra_json 中 JSON_EXTRACT 动态条件组合（XML foreach + 参数绑定）
 * - 维度键白名单正则校验 + 值参数化绑定，杜绝 SQL 注入
 * - 毫秒级耗时统计、检索历史留痕、CSV 取证导出、事件时间轴
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class ForensicService {

    private final AuditLogMapper auditLogMapper;
    private final ForensicQueryMapper queryMapper;
    /** 分级分权数据面：取证检索/时间轴/导出统一做行级过滤 */
    private final DataScopeHelper dataScopeHelper;

    private static final ObjectMapper JSON = new ObjectMapper();
    /** 扩展维度键白名单：字母/数字/下划线/点/短横线 */
    private static final String DIM_KEY_REGEX = "[A-Za-z][A-Za-z0-9_.-]{0,63}";
    private static final int MAX_DIMENSIONS = 50;
    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    /** 组合检索（返回带耗时的结果） */
    public Map<String, Object> search(Map<String, Object> query, long page, long size) {
        long t0 = System.currentTimeMillis();
        AuditLogQuery q = toQuery(query);
        q.offset = Math.max(0, (page - 1) * size);
        q.limit = size;
        long total = auditLogMapper.countSearch(q);
        List<AuditLog> rows = total == 0 ? List.of() : auditLogMapper.search(q);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("list", rows);
        result.put("total", total);
        result.put("page", page);
        result.put("size", size);
        result.put("elapsedMs", System.currentTimeMillis() - t0);
        return result;
    }

    /** 事件时间轴（按时间正序，最多 500 条） */
    public List<AuditLog> timeline(Map<String, Object> query) {
        return auditLogMapper.searchTimeline(toQuery(query));
    }

    /** 日志原文详情（带数据范围校验，防止按 id 枚举越权读原文） */
    public AuditLog rawById(Long id) {
        if (id == null) return null;
        AuditLogQuery q = new AuditLogQuery();
        q.id = id;
        q.scope = dataScopeHelper.current();
        return auditLogMapper.searchByIdScoped(q);
    }

    /** CSV 取证导出（最多 10000 条，UTF-8 BOM 兼容 Excel） */
    public byte[] exportCsv(Map<String, Object> query, int limit) {
        int n = Math.max(1, Math.min(limit, 10000));
        AuditLogQuery q = toQuery(query);
        q.offset = 0;
        q.limit = n;
        List<AuditLog> rows = auditLogMapper.search(q);
        StringBuilder sb = new StringBuilder();
        sb.append("事件ID,日志时间,事件名称,事件分类,源IP,目的IP,账号,主机,等级,风险分,厂商,产品,解析状态,日志原文\n");
        for (AuditLog l : rows) {
            sb.append(csv(l.getEventId())).append(',').append(csv(time(l))).append(',')
                    .append(csv(l.getEventName())).append(',').append(csv(l.getEventCategory())).append(',')
                    .append(csv(l.getSourceIp())).append(',').append(csv(l.getDestIp())).append(',')
                    .append(csv(l.getUserName())).append(',').append(csv(l.getHostName())).append(',')
                    .append(csv(l.getThreatLevel())).append(',').append(csv(l.getRiskScore())).append(',')
                    .append(csv(l.getVendor())).append(',').append(csv(l.getProduct())).append(',')
                    .append(csv(l.getParseStatus())).append(',').append(csv(l.getRawMessage())).append('\n');
        }
        byte[] body = sb.toString().getBytes(StandardCharsets.UTF_8);
        byte[] bom = new byte[]{(byte) 0xEF, (byte) 0xBB, (byte) 0xBF};
        byte[] out = new byte[bom.length + body.length];
        System.arraycopy(bom, 0, out, 0, bom.length);
        System.arraycopy(body, 0, out, bom.length, body.length);
        return out;
    }

    /** 保存检索条件（取证过程留痕） */
    public ForensicQuery saveQuery(Map<String, Object> payload, String user) {
        ForensicQuery f = new ForensicQuery();
        f.setQueryName(str(payload.get("queryName")) == null ? "未命名检索" : str(payload.get("queryName")));
        if (f.getQueryName().length() > 100) f.setQueryName(f.getQueryName().substring(0, 100));
        try {
            f.setQueryJson(JSON.writeValueAsString(payload.get("query") == null ? payload : payload.get("query")));
        } catch (Exception e) {
            f.setQueryJson("{}");
        }
        f.setResultCount(parseLong(payload.get("resultCount")));
        f.setElapsedMs(parseLong(payload.get("elapsedMs")));
        f.setCreatedBy(user == null ? "system" : user);
        queryMapper.insert(f);
        return f;
    }

    /** 检索历史分页 */
    public Map<String, Object> history(long page, long size) {
        long offset = Math.max(0, (page - 1) * size);
        long total = queryMapper.countAll();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("list", total == 0 ? List.of() : queryMapper.selectPage(offset, size));
        m.put("total", total);
        m.put("page", page);
        m.put("size", size);
        return m;
    }

    public boolean deleteHistory(Long id) {
        return id != null && queryMapper.deleteById(id) > 0;
    }

    /** 把前端提交的条件翻译为查询对象（数据范围 + 白名单校验的扩展维度） */
    private AuditLogQuery toQuery(Map<String, Object> query) {
        AuditLogQuery q = new AuditLogQuery();
        q.scope = dataScopeHelper.current();
        if (query == null) return q;
        String keyword = nz(query.get("keyword"));
        if (keyword != null) {
            q.keyword = keyword.length() > 128 ? keyword.substring(0, 128) : keyword;
        }
        q.startTime = parseTime(str(query.get("startTime")), false);
        q.endTime = parseTime(str(query.get("endTime")), true);
        q.sourceIp = trunc(nz(query.get("sourceIp")));
        q.destIp = trunc(nz(query.get("destIp")));
        q.userName = trunc(nz(query.get("userName")));
        q.hostName = trunc(nz(query.get("hostName")));
        q.eventCategory = trunc(nz(query.get("eventCategory")));
        q.eventName = trunc(nz(query.get("eventName")));
        q.logType = trunc(nz(query.get("logType")));
        q.vendor = trunc(nz(query.get("vendor")));
        q.product = trunc(nz(query.get("product")));
        q.protocol = trunc(nz(query.get("protocol")));
        q.parseStatus = trunc(nz(query.get("parseStatus")));
        q.threatLevel = parseInt(query.get("threatLevel"));
        q.minRisk = parseInt(query.get("minRisk"));

        // 200+ 扩展维度组合过滤：{field, op, value} 或 {"field": value} 两种提交形式
        List<AuditLogQuery.Dim> dims = new ArrayList<>();
        Object raw = query.get("dimensions");
        if (raw instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> e : map.entrySet()) {
                if (dims.size() >= MAX_DIMENSIONS) break;
                addDim(dims, str(e.getKey()), "eq", e.getValue());
            }
        } else if (raw instanceof Iterable<?> list) {
            for (Object item : list) {
                if (dims.size() >= MAX_DIMENSIONS) break;
                if (!(item instanceof Map<?, ?> m)) continue;
                String op = nz(m.get("op"));
                addDim(dims, str(m.get("field")), op == null ? "eq" : op, m.get("value"));
            }
        }
        q.dimensions = dims.isEmpty() ? null : dims;
        return q;
    }

    /** 单条扩展维度条件：键白名单 + 操作符白名单 + 数值校验（值由 XML 参数绑定） */
    private void addDim(List<AuditLogQuery.Dim> dims, String key, String op, Object value) {
        if (key == null || !key.matches(DIM_KEY_REGEX) || value == null) return;
        String v = String.valueOf(value);
        if (v.isBlank() || v.length() > 256) return;
        String normalized = op == null ? "eq" : op.toLowerCase(Locale.ROOT);
        if (!Set.of("eq", "neq", "like", "gt", "lt").contains(normalized)) {
            normalized = "eq";
        }
        if (("gt".equals(normalized) || "lt".equals(normalized)) && !v.matches("-?\\d+(\\.\\d+)?")) {
            // 静默丢弃条件会让用户以为已过滤，实际返回全量数据
            throw new IllegalArgumentException("维度 " + key + " 的 gt/lt 条件必须是数值");
        }
        dims.add(new AuditLogQuery.Dim(key, normalized, v));
    }

    private static String trunc(String v) {
        return v == null ? null : (v.length() > 128 ? v.substring(0, 128) : v);
    }

    private static LocalDateTime parseTime(String value, boolean endOfDay) {
        if (value == null || value.isBlank()) return null;
        try {
            String v = value.trim().replace('T', ' ');
            if (v.length() == 10) {
                LocalDate d = LocalDate.parse(v);
                return endOfDay ? d.atTime(23, 59, 59) : d.atStartOfDay();
            }
            return LocalDateTime.parse(v, TS);
        } catch (Exception e) {
            return null;
        }
    }

    private static String time(AuditLog l) {
        return l.getLogTime() == null ? "" : l.getLogTime().format(TS);
    }

    private static String csv(Object o) {
        if (o == null) return "";
        String s = String.valueOf(o).replace("\"", "\"\"");
        s = s.replaceAll("[\\r\\n]+", " ");
        // 安全修复：CSV 公式注入防护。日志原文/账号等字段由外部可控，
        // 若以 = + - @ 或制表符/回车开头，Excel/WPS 打开时会当作公式执行（DDE/WEBSERVICE 外带）。
        // 前置单引号并限制单元格长度，避免终端被注入。
        String trimmed = s.stripLeading();
        if (!trimmed.isEmpty() && "=+-@\t\r".indexOf(trimmed.charAt(0)) >= 0) {
            s = "'" + s;
        }
        if (s.length() > 32767) s = s.substring(0, 32767);
        return "\"" + s + "\"";
    }

    private static String str(Object o) { return o == null ? null : String.valueOf(o); }

    private static String nz(Object o) {
        String s = str(o);
        return s == null || s.isBlank() ? null : s.trim();
    }

    private static Integer parseInt(Object o) {
        try { return o == null || str(o).isBlank() ? null : Integer.valueOf(str(o)); }
        catch (Exception e) { return null; }
    }

    private static Long parseLong(Object o) {
        try { return o == null ? 0L : Long.valueOf(str(o)); } catch (Exception e) { return 0L; }
    }
}
