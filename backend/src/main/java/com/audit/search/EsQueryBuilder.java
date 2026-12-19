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
                            "rawMessage^3", "rawMessage.keyword", "eventName.text",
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
                if (d.getField() == null || d.getValue() == null) continue;
                filter.add(Map.of("match_phrase", Map.of("extraJson", d.getValue())));
            }
        }
        applyScope(filter, q.scope);

        Map<String, Object> bool = new LinkedHashMap<>();
        if (!must.isEmpty()) bool.put("must", must);
        if (!filter.isEmpty()) bool.put("filter", filter);
        if (bool.isEmpty()) bool.put("must", List.of(Map.of("match_all", Map.of())));
        return Map.of("bool", bool);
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
