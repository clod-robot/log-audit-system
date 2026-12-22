package com.audit.search.pipe;

import com.audit.query.AuditLogQuery;
import com.audit.search.EsDocumentMapper;
import com.audit.search.EsQueryBuilder;
import com.audit.search.SearchProperties;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.elasticsearch.client.Request;
import org.elasticsearch.client.Response;
import org.elasticsearch.client.RestClient;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 版本B管道执行器：把管道条件翻译为结构化 ES DSL（不使用 query_string 直传用户原文），
 * stats 翻译为嵌套 terms + 度量聚合；返回行结构与 MySQL 版一致。
 */
@Slf4j
@Component
@ConditionalOnProperty(name = "audit.search.engine", havingValue = "elasticsearch")
@RequiredArgsConstructor
public class EsPipeExecutor implements PipeExecutor {

    private final RestClient restClient;
    private final SearchProperties props;
    private final EsDocumentMapper docMapper;

    @Override
    public String engine() {
        return "elasticsearch";
    }

    @Override
    public List<Map<String, Object>> scan(AuditLogQuery base, PipeModel.Query pipe, int limit) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("size", limit);
        body.put("track_total_hits", false);
        body.put("query", query(base, pipe));
        body.put("sort", List.of(
                Map.of("logTime", Map.of("order", "desc", "unmapped_type", "date")),
                Map.of("id", Map.of("order", "desc", "unmapped_type", "long"))));
        body.put("_source", List.of("id", "logTime", "logType", "sourceIp", "destIp", "userName",
                "hostName", "eventCategory", "eventName", "threatLevel", "riskScore", "parseStatus",
                "vendor", "product", "protocol"));

        Map<String, Object> result = request(body);
        List<Map<String, Object>> out = new ArrayList<>();
        Object hitsObj = result.get("hits");
        if (hitsObj instanceof Map<?, ?> hits && hits.get("hits") instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof Map<?, ?> hit && hit.get("_source") instanceof Map<?, ?> src) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    for (Map.Entry<?, ?> e : src.entrySet()) {
                        row.put(String.valueOf(e.getKey()), e.getValue());
                    }
                    out.add(PipeRows.normalizeScan(row));
                }
            }
        }
        return out;
    }

    @Override
    @SuppressWarnings("unchecked")
    public List<Map<String, Object>> aggregate(AuditLogQuery base, PipeModel.Query pipe, int limit) {
        PipeModel.Agg agg = pipe.agg();
        Map<String, Object> leaf = new LinkedHashMap<>();
        if (!"count".equals(agg.func())) {
            leaf.put("metric", Map.of(agg.func(),
                    Map.of("field", PipeFieldCatalog.get(agg.field()).esField())));
        }
        List<String> groups = pipe.groupBy();
        Map<String, Object> aggs = leaf;
        for (int i = groups.size() - 1; i >= 0; i--) {
            Map<String, Object> terms = new LinkedHashMap<>();
            terms.put("field", PipeFieldCatalog.get(groups.get(i)).esField());
            terms.put("size", limit);
            Map<String, Object> level = new LinkedHashMap<>();
            level.put("terms", terms);
            if (!aggs.isEmpty()) level.put("aggs", aggs);
            aggs = Map.of("by_g" + i, level);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("size", 0);
        body.put("track_total_hits", false);
        body.put("query", query(base, pipe));
        body.put("aggs", aggs);

        Map<String, Object> result = request(body);
        Object aggsObj = result.get("aggregations");
        List<Map<String, Object>> out = new ArrayList<>();
        if (aggsObj instanceof Map<?, ?> am && am.get("by_g0") instanceof Map<?, ?> root) {
            gather((Map<String, Object>) root, 0, groups.size(), out, limit);
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private void gather(Map<String, Object> level, int depth, int total,
                        List<Map<String, Object>> out, int limit) {
        Object bucketsObj = level.get("buckets");
        if (!(bucketsObj instanceof List<?> buckets)) return;
        for (Object o : buckets) {
            if (!(o instanceof Map<?, ?> bm) || out.size() >= limit) continue;
            String key = String.valueOf(bm.get("key"));
            Object count = bm.get("doc_count");
            if (depth + 1 < total && bm.get("by_g" + (depth + 1)) instanceof Map<?, ?> next) {
                gatherPrefixed((Map<String, Object>) next, depth + 1, total, key, out, limit);
            } else {
                Object metric = null;
                if (bm.get("metric") instanceof Map<?, ?> mm) {
                    Object value = mm.get("value");
                    if (value instanceof Number n) metric = n.doubleValue();
                }
                out.add(PipeRows.normalizeAggregate(key, count, metric));
            }
        }
    }

    @SuppressWarnings("unchecked")
    private void gatherPrefixed(Map<String, Object> level, int depth, int total, String prefix,
                                List<Map<String, Object>> out, int limit) {
        Object bucketsObj = level.get("buckets");
        if (!(bucketsObj instanceof List<?> buckets)) return;
        for (Object o : buckets) {
            if (!(o instanceof Map<?, ?> bm) || out.size() >= limit) continue;
            String key = prefix + "|" + bm.get("key");
            Object count = bm.get("doc_count");
            if (depth + 1 < total && bm.get("by_g" + (depth + 1)) instanceof Map<?, ?> next) {
                gatherPrefixed((Map<String, Object>) next, depth + 1, total, key, out, limit);
            } else {
                Object metric = null;
                if (bm.get("metric") instanceof Map<?, ?> mm && mm.get("value") instanceof Number n) {
                    metric = n.doubleValue();
                }
                out.add(PipeRows.normalizeAggregate(key, count, metric));
            }
        }
    }

    private Map<String, Object> query(AuditLogQuery base, PipeModel.Query pipe) {
        List<Map<String, Object>> filters = new ArrayList<>();
        for (PipeModel.Condition c : pipe.allFilters()) {
            filters.add(clause(c));
        }
        Map<String, Object> wrapper = new LinkedHashMap<>();
        wrapper.put("must", List.of(EsQueryBuilder.build(base)));
        if (!filters.isEmpty()) wrapper.put("filter", filters);
        return Map.of("bool", wrapper);
    }

    private Map<String, Object> clause(PipeModel.Condition c) {
        PipeFieldCatalog.Field f = PipeFieldCatalog.get(c.field());
        Object value = f.numeric() ? Double.valueOf(c.value()) : c.value();
        return switch (c.op()) {
            case "eq" -> Map.of("term", Map.of(f.esField(), value));
            case "neq" -> Map.of("bool", Map.of("must_not",
                    Map.of("term", Map.of(f.esField(), value))));
            case "gt", "gte", "lt", "lte" -> Map.of("range", Map.of(f.esField(),
                    Map.of(switch (c.op()) {
                        case "gt" -> "gt";
                        case "gte" -> "gte";
                        case "lt" -> "lt";
                        default -> "lte";
                    }, value)));
            case "like" -> Map.of("match_phrase", Map.of(f.esField(), c.value()));
            default -> throw new IllegalArgumentException("不支持的操作符: " + c.op());
        };
    }

    private Map<String, Object> request(Map<String, Object> body) {
        try {
            Request req = new Request("POST", "/" + props.getEsIndex() + "/_search");
            req.setJsonEntity(docMapper.objectMapper().writeValueAsString(body));
            Response resp = restClient.performRequest(req);
            byte[] bytes = readAll(resp);
            return docMapper.readMap(new String(bytes, StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException("ES 管道查询失败: " + e.getMessage(), e);
        }
    }

    private byte[] readAll(Response resp) throws IOException {
        try (var in = resp.getEntity().getContent()) {
            return in.readAllBytes();
        }
    }
}
