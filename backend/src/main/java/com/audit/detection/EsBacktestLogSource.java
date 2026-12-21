package com.audit.detection;

import com.audit.entity.AuditLog;
import com.audit.search.EsDocumentMapper;
import com.audit.search.SearchProperties;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.elasticsearch.client.Request;
import org.elasticsearch.client.Response;
import org.elasticsearch.client.RestClient;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/**
 * 版本B（Elasticsearch）回测日志源：search_after 按 (logTime ASC, id ASC) 顺序翻页，只读。
 * 查询走稳定读别名（覆盖全部周索引），不依赖分词，命中后从 _source 还原 AuditLog。
 */
@Slf4j
@Component
@ConditionalOnProperty(name = "audit.search.engine", havingValue = "elasticsearch")
@RequiredArgsConstructor
public class EsBacktestLogSource implements BacktestLogSource {

    private static final DateTimeFormatter DF = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final RestClient restClient;
    private final SearchProperties props;
    private final EsDocumentMapper docMapper;

    @Override
    public String engineName() {
        return "elasticsearch";
    }

    @Override
    @SuppressWarnings("unchecked")
    public long scan(LocalDateTime start, LocalDateTime end, int maxScan, int batchSize,
                     Consumer<List<AuditLog>> consumer) {
        long scanned = 0;
        List<Object> searchAfter = null;
        try {
            while (scanned < maxScan) {
                int limit = (int) Math.min(batchSize, maxScan - scanned);
                Map<String, Object> body = new LinkedHashMap<>();
                body.put("size", limit);
                body.put("track_total_hits", false);
                body.put("query", Map.of("bool", Map.of("filter", List.of(
                        Map.of("range", Map.of("logTime", Map.of(
                                "gte", start.format(DF), "lte", end.format(DF))))))));
                body.put("sort", List.of(
                        Map.of("logTime", Map.of("order", "asc", "unmapped_type", "date")),
                        Map.of("id", Map.of("order", "asc", "unmapped_type", "long"))));
                if (searchAfter != null) {
                    body.put("search_after", searchAfter);
                }
                Request req = new Request("POST", "/" + props.getEsIndex() + "/_search");
                req.setJsonEntity(docMapper.objectMapper().writeValueAsString(body));
                Response resp = restClient.performRequest(req);
                String json = new String(resp.getEntity().getContent().readAllBytes(), StandardCharsets.UTF_8);
                Map<String, Object> result = docMapper.readMap(json);
                Object hitsObj = result.get("hits");
                if (!(hitsObj instanceof Map<?, ?> hits)) break;
                Object listObj = hits.get("hits");
                if (!(listObj instanceof List<?> hitList) || hitList.isEmpty()) break;
                List<AuditLog> logs = new ArrayList<>(hitList.size());
                for (Object o : hitList) {
                    if (!(o instanceof Map<?, ?> hit)) continue;
                    Object sortObj = hit.get("sort");
                    if (sortObj instanceof List<?> sortVals && !sortVals.isEmpty()) {
                        searchAfter = new ArrayList<>(sortVals);
                    }
                    Object src = hit.get("_source");
                    if (src instanceof Map<?, ?> sm) {
                        logs.add(docMapper.fromDocument((Map<String, Object>) sm));
                    }
                }
                if (logs.isEmpty()) break;
                consumer.accept(logs);
                scanned += logs.size();
                if (hitList.size() < limit) break;
            }
        } catch (Exception e) {
            throw new IllegalStateException("ES 回测扫描失败: " + e.getMessage(), e);
        }
        return scanned;
    }
}
