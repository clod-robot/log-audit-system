package com.audit.search;

import com.audit.common.PageResult;
import com.audit.entity.AuditLog;
import com.audit.metrics.SearchMetrics;
import com.audit.query.AuditLogQuery;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.elasticsearch.client.Request;
import org.elasticsearch.client.Response;
import org.elasticsearch.client.RestClient;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 版本B检索引擎：Elasticsearch 全文检索。
 *
 * <p>把 {@link AuditLogQuery} 翻译为 ES bool query：keyword 用 multi_match 走索引映射配置的中文分词器
 * （ngram / ik_smart / ik_max_word 由别名指向的物理索引决定），
 * 结构化字段用 term/range，数据范围（SELF/NODE）下推为 filter 保证不越权，按 log_time 排序分页。</p>
 *
 * <p>检索统一走稳定别名（{@code audit.search.es-index}），分词器切换/索引重建期间由别名原子切换，
 * 查询代码无需感知。R1 起：有时间范围的查询由 {@link EsSearchPlanner} 裁剪为命中周索引（单请求、多索引），
 * 无范围/大范围回退整别名。</p>
 *
 * <p>ES 存全文档，命中结果直接从 source 反序列化，无需二次查库。ES 不可达时抛出明确异常，
 * 由上层决定是否降级——但数据范围过滤绝不放宽。</p>
 */
@Slf4j
@Component
@ConditionalOnProperty(name = "audit.search.engine", havingValue = "elasticsearch")
@RequiredArgsConstructor
public class ElasticsearchSearchEngine implements LogSearchEngine {

    private final RestClient restClient;
    private final SearchProperties props;
    private final EsDocumentMapper docMapper;
    private final EsIndexManager indexManager;
    private final SearchMetrics searchMetrics;

    @Override
    public String engineName() {
        return "elasticsearch";
    }

    @Override
    public boolean isAvailable() {
        return indexManager.healthy();
    }

    @Override
    public PageResult<AuditLog> search(AuditLogQuery q, long page, long size) {
        long from = Math.max(0, (page - 1) * size);
        int window = props.getEsMaxResultWindow() > 0 ? props.getEsMaxResultWindow() : 10000;
        if (from + size > window) {
            // 深分页保护：ES 默认 index.max_result_window=10000，越界时 ES 报原始错误（500 文案不可读），
            // 这里提前给出可操作提示，由全局异常处理转为 400。
            throw new IllegalArgumentException(
                    "翻页过深（from+size 超过 " + window + "），请收窄时间范围或增加过滤条件");
        }
        long t0 = System.nanoTime();
        boolean ok = false;
        try {
            Map<String, Object> query = EsQueryBuilder.build(q);
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("from", from);
            body.put("size", size);
            int trackCap = props.getEsTrackTotalHits() > 0 ? props.getEsTrackTotalHits() : 10000;
            body.put("track_total_hits", trackCap);
            body.put("sort", List.of(
                    Map.of("logTime", Map.of("order", "desc", "unmapped_type", "date")),
                    Map.of("id", Map.of("order", "desc", "unmapped_type", "long"))));
            body.put("query", query);

            Request req = new Request("POST", "/" + targetIndices(q) + "/_search");
            req.setJsonEntity(docMapper.objectMapper().writeValueAsString(body));
            Response resp = restClient.performRequest(req);
            Map<String, Object> result = docMapper.readMap(readBody(resp));
            PageResult<AuditLog> r = parseHits(result, page, size);
            ok = true;
            return r;
        } catch (org.elasticsearch.client.ResponseException re) {
            String b = re.getResponse() == null ? "" : safeRead(re.getResponse());
            if (b.contains("index_not_found_exception")) {
                throw new IllegalStateException("ES 索引不存在，请先执行索引重建: " + props.getEsIndex(), re);
            }
            throw new IllegalStateException("ES 检索失败: " + re.getMessage(), re);
        } catch (IOException e) {
            throw new IllegalStateException("ES 检索 IO 异常: " + e.getMessage(), e);
        } catch (Exception e) {
            throw new IllegalStateException("ES 检索失败: " + e.getMessage(), e);
        } finally {
            long ms = (System.nanoTime() - t0) / 1_000_000L;
            long slowMs = props.getEsSlowQueryMs();
            boolean slow = ok && slowMs > 0 && ms >= slowMs;
            searchMetrics.record(ms, !ok, slow);
            if (slow) {
                log.warn("[ES检索] 慢查询 {}ms（阈值 {}ms）：page={} size={} keyword={} 时间范围=[{}, {}]",
                        ms, slowMs, page, size, q.keyword, q.startTime, q.endTime);
            }
        }
    }

    /**
     * 检索目标：有时间范围时按周裁剪候选索引（单请求多索引），否则（或无索引/未命中任何索引）用整别名。
     * 裁剪只减少参与查询的索引数，不改变查询体里的范围过滤与数据范围过滤。
     */
    private String targetIndices(AuditLogQuery q) {
        String alias = props.getEsIndex();
        if (!props.isEsPruneIndices()) {
            return alias;
        }
        try {
            List<String> all = indexManager.listIndices(alias);
            if (all.size() <= 1) {
                return alias;
            }
            List<String> planned = EsSearchPlanner.plan(all, q.startTime, q.endTime, LocalDate.now());
            return planned.isEmpty() ? alias : String.join(",", planned);
        } catch (Exception e) {
            log.debug("[ES检索] 计算候选周索引失败，回退整别名: {}", e.getMessage());
            return alias;
        }
    }

    @Override
    public Map<String, Object> aggregate(AuditLogQuery q, String field, int size) {
        String f = LogAggregateSupport.normalizeField(field);
        int n = LogAggregateSupport.normalizeSize(size);
        long t0 = System.nanoTime();
        boolean ok = false;
        try {
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("size", 0);
            body.put("track_total_hits", false);
            body.put("query", EsQueryBuilder.build(q));
            Map<String, Object> terms = new LinkedHashMap<>();
            terms.put("field", f);
            terms.put("size", n);
            body.put("aggs", Map.of("by_field", Map.of("terms", terms)));

            Request req = new Request("POST", "/" + targetIndices(q) + "/_search");
            req.setJsonEntity(docMapper.objectMapper().writeValueAsString(body));
            Response resp = restClient.performRequest(req);
            Map<String, Object> result = docMapper.readMap(readBody(resp));
            ok = true;
            return parseBuckets(f, result);
        } catch (org.elasticsearch.client.ResponseException re) {
            String b = re.getResponse() == null ? "" : safeRead(re.getResponse());
            if (b.contains("index_not_found_exception")) {
                throw new IllegalStateException("ES 索引不存在，请先执行索引重建: " + props.getEsIndex(), re);
            }
            throw new IllegalStateException("ES 聚合失败: " + re.getMessage(), re);
        } catch (IOException e) {
            throw new IllegalStateException("ES 聚合 IO 异常: " + e.getMessage(), e);
        } catch (Exception e) {
            throw new IllegalStateException("ES 聚合失败: " + e.getMessage(), e);
        } finally {
            long ms = (System.nanoTime() - t0) / 1_000_000L;
            long slowMs = props.getEsSlowQueryMs();
            boolean slow = ok && slowMs > 0 && ms >= slowMs;
            searchMetrics.record(ms, !ok, slow);
            if (slow) {
                log.warn("[ES聚合] 慢查询 {}ms（阈值 {}ms）：field={}", ms, slowMs, f);
            }
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> parseBuckets(String field, Map<String, Object> result) {
        List<Map<String, Object>> buckets = new ArrayList<>();
        Object aggsObj = result.get("aggregations");
        if (aggsObj instanceof Map<?, ?> aggs) {
            Object byField = aggs.get("by_field");
            if (byField instanceof Map<?, ?> bf) {
                Object list = ((Map<String, Object>) bf).get("buckets");
                if (list instanceof List<?> l) {
                    for (Object o : l) {
                        if (o instanceof Map<?, ?> bm) {
                            Map<String, Object> item = new LinkedHashMap<>();
                            item.put("value", bm.get("key"));
                            Object dc = bm.get("doc_count");
                            item.put("count", dc instanceof Number nn ? nn.longValue() : 0L);
                            buckets.add(item);
                        }
                    }
                }
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("field", field);
        out.put("buckets", buckets);
        return out;
    }

    @SuppressWarnings("unchecked")
    private PageResult<AuditLog> parseHits(Map<String, Object> result, long page, long size) {
        Map<String, Object> hits = (Map<String, Object>) result.get("hits");
        Object totalObj = hits.get("total");
        long total = 0;
        if (totalObj instanceof Map<?, ?> tm) {
            total = ((Number) tm.get("value")).longValue();
        } else if (totalObj instanceof Number n) {
            total = n.longValue();
        }
        List<Map<String, Object>> hitList = (List<Map<String, Object>>) hits.get("hits");
        List<AuditLog> records = new ArrayList<>();
        if (hitList != null) {
            for (Map<String, Object> hit : hitList) {
                Object src = hit.get("_source");
                if (src instanceof Map<?, ?> sm) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> source = (Map<String, Object>) sm;
                    records.add(docMapper.fromDocument(source));
                }
            }
        }
        return PageResult.of(records, total, page, size);
    }

    private String readBody(Response resp) throws IOException {
        return new String(resp.getEntity().getContent().readAllBytes(), StandardCharsets.UTF_8);
    }

    private String safeRead(Response resp) {
        try {
            return readBody(resp);
        } catch (Exception e) {
            return "";
        }
    }
}
