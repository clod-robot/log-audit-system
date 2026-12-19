package com.audit.search;

import com.audit.common.PageResult;
import com.audit.entity.AuditLog;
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
 * 查询代码无需感知。</p>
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
        try {
            Map<String, Object> query = EsQueryBuilder.build(q);
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("from", Math.max(0, (page - 1) * size));
            body.put("size", size);
            body.put("track_total_hits", true);
            body.put("sort", List.of(
                    Map.of("logTime", Map.of("order", "desc", "unmapped_type", "date")),
                    Map.of("id", Map.of("order", "desc", "unmapped_type", "long"))));
            body.put("query", query);

            Request req = new Request("POST", "/" + props.getEsIndex() + "/_search");
            req.setJsonEntity(docMapper.objectMapper().writeValueAsString(body));
            Response resp = restClient.performRequest(req);
            Map<String, Object> result = docMapper.readMap(readBody(resp));
            return parseHits(result, page, size);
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
        }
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
