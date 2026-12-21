package com.audit.search;

import com.audit.query.AuditLogQuery;
import com.audit.security.DataScopeHelper;

import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 把 {@link AuditLogQuery} 翻译为 ES bool query 的纯函数（无 I/O，可单测）。
 *
 * <p>抽出成独立类的主要目的是对<b>数据范围过滤</b>做确定性测试——这是安全红线，
 * 必须证明版本B与版本A的 SELF/NODE 越权语义完全一致，且绝不因为配置错误而放宽。</p>
 */
public final class EsQueryBuilder {

    static final DateTimeFormatter DF = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private EsQueryBuilder() {
    }

    public static Map<String, Object> build(AuditLogQuery q) {
        List<Map<String, Object>> must = new ArrayList<>();
        List<Map<String, Object>> filter = new ArrayList<>();

        if (q.keyword != null && !q.keyword.isBlank()) {
            must.add(Map.of("multi_match", Map.of(
                    "query", q.keyword,
                    "fields", new String[]{
                            "rawMessage^3", "eventName.text",
                            "userName^2", "sourceIp", "destIp", "hostName"},
                    "type", "best_fields",
                    "operator", "or",
                    "minimum_should_match", "1")));
        }

        term(filter, "id", q.id);
        term(filter, "logType", q.logType);
        term(filter, "sourceIp", q.sourceIp);
        term(filter, "destIp", q.destIp);
        term(filter, "userName", q.userName);
        term(filter, "hostName", q.hostName);
        term(filter, "eventCategory", q.eventCategory);
        term(filter, "eventName", q.eventName);
        term(filter, "vendor", q.vendor);
        term(filter, "product", q.product);
        term(filter, "protocol", q.protocol);
        term(filter, "parseStatus", q.parseStatus);
        term(filter, "threatLevel", q.threatLevel);
        range(filter, "logTime", q.startTime == null ? null : q.startTime.format(DF),
                q.endTime == null ? null : q.endTime.format(DF));
        if (q.minRisk != null) {
            range(filter, "riskScore", q.minRisk, null);
        }
        if (q.dimensions != null) {
            for (AuditLogQuery.Dim d : q.dimensions) {
                if (d == null || d.getField() == null || d.getField().isBlank() || d.getValue() == null) continue;
                filter.add(dimFilter(d));
            }
        }
        applyScope(filter, q.scope);

        Map<String, Object> bool = new LinkedHashMap<>();
        if (!must.isEmpty()) bool.put("must", must);
        if (!filter.isEmpty()) bool.put("filter", filter);
        if (bool.isEmpty()) bool.put("must", List.of(Map.of("match_all", Map.of())));
        return Map.of("bool", bool);
    }

    /**
     * 扩展维度（dimensions）过滤：R2 修复——原实现忽略 {@code d.getField()} 与操作符，只拿 value 做 match_phrase。
     * <p>extraJson 在 ES 中映射为 text（内容为紧凑 JSON 字符串，如 <code>{"action":"login","port":443}</code>），
     * 没有独立的字段索引，因此按「JSON 键值对子串短语」近似匹配：</p>
     * <ul>
     *   <li>eq：extraJson 中包含 <code>"field":"value"</code> 或 <code>"field":value</code>（字符串/数字二选一）；</li>
     *   <li>neq：eq 的 must_not；</li>
     *   <li>like：extraJson 中出现 <code>"field":</code> 且包含 value（与 MySQL 的 LIKE '%value%' 近似等价）；</li>
     *   <li>gt/lt：text 字段无法做数值比较，明确报 400 降级提示（MySQL 引擎支持），不静默忽略。</li>
     * </ul>
     */
    static Map<String, Object> dimFilter(AuditLogQuery.Dim d) {
        String field = d.getField().trim();
        if (!field.matches("[A-Za-z0-9_.-]{1,64}")) {
            throw new IllegalArgumentException("扩展字段名非法: " + field);
        }
        String value = d.getValue();
        if (value.length() > 200) {
            throw new IllegalArgumentException("扩展字段过滤值过长（上限 200 字符）");
        }
        String op = d.getOp() == null || d.getOp().isBlank() ? "eq" : d.getOp().trim().toLowerCase();
        String key = "\"" + field + "\":";
        String esc = value.replace("\\", "\\\\").replace("\"", "\\\"");
        return switch (op) {
            case "eq" -> eqClause(key, value, esc);
            case "neq" -> Map.of("bool", Map.of("must_not", List.of(eqClause(key, value, esc))));
            case "like" -> Map.of("bool", Map.of("must", List.of(
                    extraPhrase(key),
                    Map.of("match", Map.of("extraJson", value)))));
            case "gt", "lt" -> throw new IllegalArgumentException(
                    "ES 引擎不支持对扩展字段(" + field + ")做数值范围过滤(" + op + ")，请改用 MySQL 引擎或结构化字段");
            default -> throw new IllegalArgumentException("不支持的维度操作符: " + op);
        };
    }

    private static Map<String, Object> eqClause(String key, String value, String escaped) {
        return Map.of("bool", Map.of(
                "should", List.of(
                        extraPhrase(key + "\"" + escaped + "\""),
                        extraPhrase(key + value)),
                "minimum_should_match", 1));
    }

    private static Map<String, Object> extraPhrase(String text) {
        return Map.of("match_phrase", Map.of("extraJson", text));
    }

    /** SELF：仅本人账号；NODE：本节点（可含未归属）；ALL/null：不过滤 */
    static void applyScope(List<Map<String, Object>> filter, DataScopeHelper.Scope scope) {
        if (scope == null) return;
        if ("SELF".equals(scope.mode())) {
            term(filter, "userName", scope.username());
        } else if (scope.nodeCode() == null || scope.nodeCode().isEmpty()) {
            if (scope.showUnassigned()) {
                filter.add(Map.of("bool", Map.of("must_not",
                        Map.of("exists", Map.of("field", "nodeCode")))));
            } else {
                filter.add(Map.of("term", Map.of("id", -1L))); // 恒 false：无节点且不允许未归属 => 看不到任何数据
            }
        } else if (scope.showUnassigned()) {
            filter.add(Map.of("bool", Map.of("should", List.of(
                    Map.of("term", Map.of("nodeCode", scope.nodeCode())),
                    Map.of("bool", Map.of("must_not", Map.of("exists", Map.of("field", "nodeCode"))))),
                    "minimum_should_match", 1)));
        } else {
            term(filter, "nodeCode", scope.nodeCode());
        }
    }

    static void term(List<Map<String, Object>> filter, String field, Object value) {
        if (value == null) return;
        String s = String.valueOf(value);
        if (s.isBlank()) return;
        filter.add(Map.of("term", Map.of(field, value)));
    }

    static void range(List<Map<String, Object>> filter, String field, Object gte, Object lte) {
        if (gte == null && lte == null) return;
        Map<String, Object> r = new LinkedHashMap<>();
        if (gte != null) r.put("gte", gte);
        if (lte != null) r.put("lte", lte);
        filter.add(Map.of("range", Map.of(field, r)));
    }
}
