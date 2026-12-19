package com.audit.search;

import com.audit.entity.AuditLog;
import com.audit.mapper.AuditLogMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.elasticsearch.client.Request;
import org.elasticsearch.client.Response;
import org.elasticsearch.client.RestClient;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * 版本B：ES 索引重建服务（从 MySQL 全量回灌）。
 *
 * <p>这是"能落地"的关键兜底：ES 索引损坏、映射变更、初次部署时，运维可一键重建，
 * 数据权威源始终是 MySQL。采用主键游标扫描，分批 bulk，单实例互斥防止并发重建。</p>
 */
@Slf4j
@Service
@ConditionalOnProperty(name = "audit.search.engine", havingValue = "elasticsearch")
@RequiredArgsConstructor
public class EsReindexService {

    private final AuditLogMapper auditLogMapper;
    private final EsDocumentMapper docMapper;
    private final EsIndexManager indexManager;
    private final RestClient restClient;
    private final SearchProperties props;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private volatile long lastCount = -1;
    private volatile String lastResult = "never";

    /** 重建索引：删旧 -> 建新 -> 游标全量灌入。返回处理条数。 */
    public synchronized long reindex() {
        if (!running.compareAndSet(false, true)) {
            throw new IllegalStateException("已有重建任务在执行中");
        }
        try {
            String index = props.getEsIndex();
            // 1) 删除旧索引（幂等）
            try {
                restClient.performRequest(new Request("DELETE", "/" + index));
            } catch (Exception e) {
                log.debug("[ES重建] 删除旧索引跳过: {}", e.getMessage());
            }
            // 2) 重建映射
            indexManager.createIndex();

            // 3) 游标全量灌入
            long lastId = 0;
            long total = 0;
            int batch = Math.max(100, props.getEsBulkSize());
            while (true) {
                List<AuditLog> rows = auditLogMapper.scanAfter(lastId, batch);
                if (rows.isEmpty()) {
                    break;
                }
                bulkInsert(index, rows);
                total += rows.size();
                lastId = rows.get(rows.size() - 1).getId();
                if (rows.size() < batch) {
                    break;
                }
            }
            lastCount = total;
            lastResult = "success";
            log.info("[ES重建] 完成，索引={}, 共 {} 条", index, total);
            return total;
        } catch (Exception e) {
            lastResult = "failed: " + e.getMessage();
            log.error("[ES重建] 失败: {}", e.getMessage(), e);
            throw new IllegalStateException("ES 索引重建失败: " + e.getMessage(), e);
        } finally {
            running.set(false);
        }
    }

    private void bulkInsert(String index, List<AuditLog> rows) throws Exception {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        byte[] nl = "\n".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        for (AuditLog e : rows) {
            String id = e.getEventId() != null ? e.getEventId() : String.valueOf(e.getId());
            Map<String, Object> action = Map.of("index", Map.of("_index", index, "_id", id));
            out.write(docMapper.objectMapper().writeValueAsBytes(action));
            out.write(nl);
            out.write(docMapper.objectMapper().writeValueAsBytes(docMapper.toDocument(e)));
            out.write(nl);
        }
        out.write(nl);
        Request req = new Request("POST", "/_bulk");
        req.setJsonEntity(out.toString(java.nio.charset.StandardCharsets.UTF_8));
        Response resp = restClient.performRequest(req);
        String body = new String(resp.getEntity().getContent().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
        Map<String, Object> m = docMapper.readMap(body);
        if (Boolean.TRUE.equals(m.get("errors"))) {
            throw new IllegalStateException("bulk 存在失败项");
        }
    }

    /** 重建状态 */
    public Map<String, Object> status() {
        return Map.of(
                "running", running.get(),
                "lastCount", lastCount,
                "lastResult", lastResult,
                "index", props.getEsIndex());
    }

    public boolean isRunning() {
        return running.get();
    }
}
