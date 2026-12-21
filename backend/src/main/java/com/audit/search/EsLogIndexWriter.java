package com.audit.search;

import com.audit.concurrent.ThreadPoolManager;
import com.audit.entity.AuditLog;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.elasticsearch.client.Request;
import org.elasticsearch.client.Response;
import org.elasticsearch.client.RestClient;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 版本B（elasticsearch）的二级索引写入器：异步 bulk 写 ES。
 *
 * <p>设计要点：</p>
 * <ul>
 *   <li>MySQL 落库成功后调用，用 write 虚拟线程池异步执行，不阻塞采集/入库线程；</li>
 *   <li>bulk 批次由 {@code audit.search.es-bulk-size} 控制，与 MySQL 批量落库解耦；</li>
 *   <li>失败默认仅计数告警（esFailFast=false），MySQL 是权威源，ES 可随时重建；</li>
 *   <li>用 event_id 作为 ES 文档 _id，天然幂等，Kafka 重放不会产生重复 ES 文档。</li>
 *   <li>写入目标为稳定<b>别名</b>：蓝绿重建/换分词器期间写入自动跟随别名指向；切换后写入落到新索引。</li>
 * </ul>
 */
@Slf4j
@Component
@ConditionalOnProperty(name = "audit.search.engine", havingValue = "elasticsearch")
@RequiredArgsConstructor
public class EsLogIndexWriter implements LogIndexWriter {

    private final RestClient restClient;
    private final SearchProperties props;
    private final EsDocumentMapper docMapper;
    private final ThreadPoolManager poolManager;

    private final AtomicLong indexedTotal = new AtomicLong();
    private final AtomicLong failedTotal = new AtomicLong();

    @Override
    public String engineName() {
        return "elasticsearch";
    }

    @Override
    public void writeBatch(List<AuditLog> logs) {
        if (logs == null || logs.isEmpty()) {
            return;
        }
        // 拷贝一份，避免异步执行时上层集合被复用/修改
        final List<AuditLog> snapshot = List.copyOf(logs);
        try {
            poolManager.getWritePool().submit(() -> doWrite(snapshot));
        } catch (RuntimeException e) {
            failedTotal.addAndGet(snapshot.size());
            log.warn("[ES索引] 提交异步任务失败: {}", e.getMessage());
            if (props.isEsFailFast()) {
                throw new IllegalStateException("ES 索引任务提交失败", e);
            }
        }
    }

    private void doWrite(List<AuditLog> logs) {
        int size = Math.max(1, props.getEsBulkSize());
        for (int from = 0; from < logs.size(); from += size) {
            List<AuditLog> chunk = logs.subList(from, Math.min(from + size, logs.size()));
            try {
                bulk(chunk);
                indexedTotal.addAndGet(chunk.size());
            } catch (Exception e) {
                failedTotal.addAndGet(chunk.size());
                log.warn("[ES索引] bulk 写入 {} 条失败: {}", chunk.size(), e.getMessage());
                if (props.isEsFailFast()) {
                    log.error("[ES索引] 按 fail-fast 策略中止本批后续写入", e);
                    break;
                }
            }
        }
    }

    private void bulk(List<AuditLog> chunk) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        String newline = "\n";
        // 写入走写别名：始终指向当前周索引；按周滚动后新数据自动落到新索引
        String writeTarget = props.getEsWriteAlias();
        for (AuditLog e : chunk) {
            String id = e.getEventId() != null ? e.getEventId() : String.valueOf(e.getId());
            Map<String, Object> action = Map.of("index", Map.of(
                    "_index", writeTarget, "_id", id));
            out.write(docMapper.objectMapper().writeValueAsBytes(action));
            out.write(newline.getBytes(StandardCharsets.UTF_8));
            out.write(docMapper.objectMapper().writeValueAsBytes(docMapper.toDocument(e)));
            out.write(newline.getBytes(StandardCharsets.UTF_8));
        }
        out.write(newline.getBytes(StandardCharsets.UTF_8)); // bulk 要求末尾换行

        Request req = new Request("POST", "/_bulk");
        req.setJsonEntity(out.toString(StandardCharsets.UTF_8));
        Response resp = restClient.performRequest(req);
        String body = new String(resp.getEntity().getContent().readAllBytes(), StandardCharsets.UTF_8);
        // 解析 errors 标志：即使 HTTP 200，单项也可能失败
        Map<String, Object> m = docMapper.readMap(body);
        Object errors = m.get("errors");
        if (Boolean.TRUE.equals(errors)) {
            throw new IllegalStateException("ES bulk 存在失败项（详见 ES 日志）");
        }
    }

    /** 索引统计（供健康/监控接口） */
    public Map<String, Object> stats() {
        return Map.of(
                "indexedTotal", indexedTotal.get(),
                "failedTotal", failedTotal.get());
    }
}
