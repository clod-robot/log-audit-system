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
 *
 * <p>下推与保护：
 * <ul>
 *   <li>BUG-03：sort/top 下推为 ES sort（字段白名单），size 使用调用方传入的 min(cap, head/top N)；
 *       stats 的 sort/top 下推为 terms 聚合 order 与 size。</li>
 *   <li>PERF-01：每级 terms 桶数受上限约束并按全局预算递减，聚合收集阶段同时限制
 *       最大桶数/最大节点数，超限时返回行列表携带 truncated=true。</li>
 * </ul>
 * </p>
 */
@Slf4j
@Component
@ConditionalOnProperty(name = "audit.search.engine", havingValue = "elasticsearch")
@RequiredArgsConstructor
public class EsPipeExecutor implements PipeExecutor {

    /** 每级 terms 聚合默认最大桶数 */
    static final int DEFAULT_TERMS_SIZE_CAP = 1000;
    /** 全局最大桶数预算（各级 terms size 之和不超过该值） */
    static final int DEFAULT_MAX_BUCKETS = 2000;
    /** 聚合结果收集阶段最多访问的节点/桶数量上限 */
    static final int DEFAULT_MAX_NODES = 5000;

    private final RestClient restClient;
    private final SearchProperties props;
    private final EsDocumentMapper docMapper;

    private int termsSizeCap = DEFAULT_TERMS_SIZE_CAP;
    private int maxBuckets = DEFAULT_MAX_BUCKETS;
    private int maxNodes = DEFAULT_MAX_NODES;

    @Override
    public String engine() {
        return "elasticsearch";
    }

    /** 测试/调优入口：调整聚合桶预算 */
    void setBudget(int termsSizeCap, int maxBuckets, int maxNodes) {
        this.termsSizeCap = Math.max(1, termsSizeCap);
        this.maxBuckets = Math.max(1, maxBuckets);
        this.maxNodes = Math.max(1, maxNodes);
    }

    @Override
    public List<Map<String, Object>> scan(AuditLogQuery base, PipeModel.Query pipe, int limit) {
        int size = PipeExecutor.effectiveLimit(pipe, limit);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("size", size);
        body.put("track_total_hits", false);
        body.put("query", query(base, pipe));
        body.put("sort", scanSort(pipe));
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
        List<String> groups = pipe.groupBy();
        int levels = groups.size();

        // PERF-01：每级 terms size = min(limit, 每级上限, 剩余预算)，按层级递减
        int effectiveLimit = PipeExecutor.effectiveLimit(pipe, limit);
        int requested = Math.min(effectiveLimit, termsSizeCap);
        boolean budgetClamped = effectiveLimit > termsSizeCap;
        int[] sizes = new int[levels];
        int remaining = Math.max(1, maxBuckets);
        for (int i = 0; i < levels; i++) {
            int size = Math.min(requested, Math.max(1, remaining));
            if (size < requested) budgetClamped = true;
            sizes[i] = size;
            remaining = Math.max(0, remaining - size);
        }

        Map<String, Object> leaf = new LinkedHashMap<>();
        if (!"count".equals(agg.func())) {
            leaf.put("metric", Map.of(agg.func(),
                    Map.of("field", PipeFieldCatalog.get(agg.field()).esField())));
        }
        Map<String, Object> sortOrder = aggregateOrder(pipe);
        Map<String, Object> countOrder = Map.of("_count", "desc");
        Map<String, Object> aggs = leaf;
        for (int i = levels - 1; i >= 0; i--) {
            Map<String, Object> terms = new LinkedHashMap<>();
            terms.put("field", PipeFieldCatalog.get(groups.get(i)).esField());
            terms.put("size", sizes[i]);
            // 单级分组：直接使用 sort/top 下推的 order；
            // 多级分组：最外层按计数降序，最内层使用 sort/top order（中间层保持默认计数降序）
            Map<String, Object> order = null;
            if (levels == 1) {
                order = sortOrder;
            } else if (i == 0) {
                order = countOrder;
            } else if (i == levels - 1) {
                order = sortOrder;
            }
            if (order != null) terms.put("order", order);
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
        PipeRows.RowList out = new PipeRows.RowList();
        if (aggsObj instanceof Map<?, ?> am && am.get("by_g0") instanceof Map<?, ?> root) {
            GatherState state = new GatherState(effectiveLimit, maxBuckets, maxNodes);
            gather((Map<String, Object>) root, 0, levels, out, state);
            if (state.truncated || budgetClamped) out.markTruncated();
        } else if (budgetClamped) {
            out.markTruncated();
        }
        return out;
    }

    /** scan 排序下推：top 优先（top N by 字段 = 按字段降序取前 N），其次 sort，默认 logTime desc, id desc */
    private List<Map<String, Object>> scanSort(PipeModel.Query pipe) {
        PipeModel.Sort effective = effectiveSort(pipe);
        if (effective != null && PipeFieldCatalog.names().contains(effective.field())) {
            PipeFieldCatalog.Field f = PipeFieldCatalog.get(effective.field());
            List<Map<String, Object>> sort = new ArrayList<>();
            Map<String, Object> opts = new LinkedHashMap<>();
            opts.put("order", effective.desc() ? "desc" : "asc");
            opts.put("unmapped_type", unmappedType(f));
            sort.add(Map.of(f.esField(), opts));
            sort.add(Map.of("id", Map.of("order", "desc", "unmapped_type", "long")));
            return sort;
        }
        return List.of(
                Map.of("logTime", Map.of("order", "desc", "unmapped_type", "date")),
                Map.of("id", Map.of("order", "desc", "unmapped_type", "long")));
    }

    /** stats 排序下推：count/metric/field 映射到 ES terms order 键，其它字段回退计数降序 */
    private Map<String, Object> aggregateOrder(PipeModel.Query pipe) {
        PipeModel.Sort effective = effectiveSort(pipe);
        String key = "_count";
        boolean desc = true;
        if (effective != null) {
            String f = effective.field();
            if ("count".equals(f)) {
                key = "_count";
                desc = effective.desc();
            } else if ("metric".equals(f) && !"count".equals(pipe.agg().func())) {
                key = "metric";
                desc = effective.desc();
            } else if ("field".equals(f)) {
                key = "_key";
                desc = effective.desc();
            }
        }
        return Map.of(key, desc ? "desc" : "asc");
    }

    private static PipeModel.Sort effectiveSort(PipeModel.Query pipe) {
        if (pipe.top() != null) {
            return new PipeModel.Sort(pipe.topField(), true);
        }
        return pipe.sort();
    }

    private static String unmappedType(PipeFieldCatalog.Field f) {
        return switch (f.type()) {
            case "number" -> "long";
            case "date" -> "date";
            default -> "keyword";
        };
    }

    private static final class GatherState {
        final int limit;
        final int maxBuckets;
        final int maxNodes;
        int buckets;
        int nodes;
        boolean truncated;

        GatherState(int limit, int maxBuckets, int maxNodes) {
            this.limit = limit;
            this.maxBuckets = maxBuckets;
            this.maxNodes = maxNodes;
        }

        boolean exhausted() {
            return buckets >= maxBuckets || nodes > maxNodes;
        }
    }

    @SuppressWarnings("unchecked")
    private void gather(Map<String, Object> level, int depth, int total,
                        List<Map<String, Object>> out, GatherState state) {
        if (state.nodes > state.maxNodes) {
            state.truncated = true;
            return;
        }
        state.nodes++;
        Object bucketsObj = level.get("buckets");
        if (!(bucketsObj instanceof List<?> buckets)) return;
        for (Object o : buckets) {
            if (state.exhausted()) {
                state.truncated = true;
                return;
            }
            if (!(o instanceof Map<?, ?> bm)) continue;
            state.buckets++;
            if (out.size() >= state.limit) continue;
            String key = String.valueOf(bm.get("key"));
            Object count = bm.get("doc_count");
            if (depth + 1 < total && bm.get("by_g" + (depth + 1)) instanceof Map<?, ?> next) {
                gatherPrefixed((Map<String, Object>) next, depth + 1, total, key, out, state);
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
                                List<Map<String, Object>> out, GatherState state) {
        if (state.nodes > state.maxNodes) {
            state.truncated = true;
            return;
        }
        state.nodes++;
        Object bucketsObj = level.get("buckets");
        if (!(bucketsObj instanceof List<?> buckets)) return;
        for (Object o : buckets) {
            if (state.exhausted()) {
                state.truncated = true;
                return;
            }
            if (!(o instanceof Map<?, ?> bm)) continue;
            state.buckets++;
            if (out.size() >= state.limit) continue;
            String key = prefix + "|" + bm.get("key");
            Object count = bm.get("doc_count");
            if (depth + 1 < total && bm.get("by_g" + (depth + 1)) instanceof Map<?, ?> next) {
                gatherPrefixed((Map<String, Object>) next, depth + 1, total, key, out, state);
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
