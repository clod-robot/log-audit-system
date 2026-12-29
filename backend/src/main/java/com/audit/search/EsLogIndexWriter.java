package com.audit.search;

import com.audit.concurrent.ThreadPoolManager;
import com.audit.entity.AuditLog;
import com.fasterxml.jackson.core.JsonGenerator;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.http.client.entity.GzipCompressingEntity;
import org.apache.http.entity.ByteArrayEntity;
import org.apache.http.entity.ContentType;
import org.elasticsearch.client.Request;
import org.elasticsearch.client.Response;
import org.elasticsearch.client.RestClient;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 版本B（elasticsearch）的二级索引写入器：异步 bulk 写 ES。
 *
 * <p>设计要点：</p>
 * <ul>
 *   <li>MySQL 落库成功后调用，用 write 虚拟线程池异步执行，不阻塞采集/入库线程；</li>
 *   <li>bulk 批次由 {@code audit.search.es-bulk-size}（条数）与 {@code es-bulk-max-bytes}（字节）共同控制，
 *       与 MySQL 批量落库解耦；</li>
 *   <li>失败默认仅计数告警（esFailFast=false），MySQL 是权威源，ES 可随时重建；</li>
 *   <li>用 event_id 作为 ES 文档 _id，天然幂等，Kafka 重放不会产生重复 ES 文档。</li>
 *   <li>写入目标为稳定<b>别名</b>：蓝绿重建/换分词器期间写入自动跟随别名指向；切换后写入落到新索引。</li>
 *   <li>OPT-C5：bulk 失败指数退避重试（es-bulk-retries / es-bulk-retry-backoff-ms）、
 *       信号量限制并发 bulk 请求数（es-bulk-concurrency）、可选请求体 gzip（es-bulk-compress）。</li>
 *   <li>OPT-E3：单个 {@link JsonGenerator} 直接流式拼接 action + 文档（{@link EsDocumentMapper#writeDocument}），
 *       不再为每条日志创建 31 项 LinkedHashMap；按条数 + 字节上限切分 bulk；补齐 bulk 请求数/耗时/字节/失败指标。</li>
 * </ul>
 */
@Slf4j
@Component
@ConditionalOnProperty(name = "audit.search.engine", havingValue = "elasticsearch")
@RequiredArgsConstructor
public class EsLogIndexWriter implements LogIndexWriter {

    private static final long MAX_BACKOFF_MS = 5000L;
    private static final byte[] NEWLINE = "\n".getBytes(StandardCharsets.UTF_8);

    private final RestClient restClient;
    private final SearchProperties props;
    private final EsDocumentMapper docMapper;
    private final ThreadPoolManager poolManager;

    private final AtomicLong indexedTotal = new AtomicLong();
    private final AtomicLong failedTotal = new AtomicLong();
    private final AtomicLong retriedTotal = new AtomicLong();
    private final AtomicLong bulkRequests = new AtomicLong();
    private final AtomicLong bulkFailures = new AtomicLong();
    private final AtomicLong bulkMsTotal = new AtomicLong();
    private final AtomicLong bytesTotal = new AtomicLong();

    /** OPT-C5：bulk 并发许可（按 es-bulk-concurrency 懒初始化，兼容直接 new 的单测） */
    private volatile Semaphore bulkPermits;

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
        int maxBytes = Math.max(1024, props.getEsBulkMaxBytes());
        int retries = Math.max(0, props.getEsBulkRetries());
        int from = 0;
        while (from < logs.size()) {
            BulkChunk chunk;
            try {
                chunk = buildNdjson(logs, from, size, maxBytes);
            } catch (Exception e) {
                int remain = logs.size() - from;
                failedTotal.addAndGet(remain);
                log.warn("[ES索引] 组装 bulk 失败，剩余 {} 条未写入: {}", remain, e.getMessage());
                return;
            }
            Exception last = null;
            boolean ok = false;
            int attempt = 0;
            for (; attempt <= retries; attempt++) {
                try {
                    bulkWithPermit(chunk.body());
                    ok = true;
                    break;
                } catch (Exception e) {
                    last = e;
                    // fail-fast：不重试，直接交上层感知；默认 false：按指数退避重试
                    if (props.isEsFailFast() || attempt >= retries) {
                        break;
                    }
                    retriedTotal.incrementAndGet();
                    long backoff = backoffMillis(attempt);
                    log.warn("[ES索引] bulk 写入 {} 条第 {} 次失败，{}ms 后重试: {}",
                            chunk.count(), attempt + 1, backoff, e.getMessage());
                    try {
                        Thread.sleep(backoff);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }
            if (ok) {
                indexedTotal.addAndGet(chunk.count());
            } else {
                failedTotal.addAndGet(chunk.count());
                log.warn("[ES索引] bulk 写入 {} 条失败（已尝试 {} 次）: {}",
                        chunk.count(), attempt + 1, last == null ? "" : last.getMessage());
                if (props.isEsFailFast()) {
                    log.error("[ES索引] 按 fail-fast 策略中止本批后续写入", last);
                    break;
                }
            }
            from = chunk.nextIndex();
        }
    }

    private long backoffMillis(int attempt) {
        long base = Math.max(1, props.getEsBulkRetryBackoffMs());
        return Math.min(MAX_BACKOFF_MS, base << Math.min(attempt, 10));
    }

    /** OPT-C5：获取并发许可后执行 bulk（等待超时即失败，计入重试/失败统计） */
    private void bulkWithPermit(byte[] body) throws Exception {
        Semaphore s = permits();
        boolean acquired;
        // OPT-E4：等待并发许可的时间与单次请求超时分离，突发排队不再被误判为 bulk 失败
        int waitMs = Math.max(100, props.getEsBulkQueueWaitMs());
        try {
            acquired = s.tryAcquire(waitMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("等待 ES bulk 并发许可被中断");
        }
        if (!acquired) {
            throw new IllegalStateException("等待 ES bulk 并发许可超时(" + waitMs + "ms)");
        }
        try {
            bulk(body);
        } finally {
            s.release();
        }
    }

    private Semaphore permits() {
        Semaphore s = bulkPermits;
        if (s == null) {
            synchronized (this) {
                if (bulkPermits == null) {
                    bulkPermits = new Semaphore(Math.max(1, props.getEsBulkConcurrency()), true);
                }
                s = bulkPermits;
            }
        }
        return s;
    }

    private void bulk(byte[] body) throws Exception {
        Request req = new Request("POST", "/_bulk");
        if (props.isEsBulkCompress()) {
            req.setEntity(new GzipCompressingEntity(new ByteArrayEntity(body, ContentType.APPLICATION_JSON)));
        } else {
            req.setEntity(new ByteArrayEntity(body, ContentType.APPLICATION_JSON));
        }
        bulkRequests.incrementAndGet();
        bytesTotal.addAndGet(body.length);
        long t0 = System.nanoTime();
        try {
            Response resp = restClient.performRequest(req);
            String respBody = new String(resp.getEntity().getContent().readAllBytes(), StandardCharsets.UTF_8);
            // 解析 errors 标志：即使 HTTP 200，单项也可能失败
            Map<String, Object> m = docMapper.readMap(respBody);
            if (Boolean.TRUE.equals(m.get("errors"))) {
                throw new IllegalStateException("ES bulk 存在失败项（详见 ES 日志）");
            }
        } catch (Exception e) {
            bulkFailures.incrementAndGet();
            throw e;
        } finally {
            bulkMsTotal.addAndGet((System.nanoTime() - t0) / 1_000_000L);
        }
    }

    /**
     * OPT-E3：用单个 JsonGenerator 直接拼接 NDJSON（action + doc 交替，末尾空行）。
     * 从 {@code from} 开始最多取 {@code maxCount} 条，且字节数达到 {@code maxBytes} 后停止（至少 1 条）。
     */
    private BulkChunk buildNdjson(List<AuditLog> logs, int from, int maxCount, int maxBytes) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream(64 * 1024);
        String writeTarget = props.getEsWriteAlias();
        int count = 0;
        int total = logs.size();
        JsonGenerator gen = docMapper.objectMapper().getFactory().createGenerator(out);
        try {
            gen.disable(JsonGenerator.Feature.AUTO_CLOSE_TARGET);
            // 关闭 Jackson 默认的根值分隔符（空格），否则 NDJSON 每行开头会多一个空格
            gen.setRootValueSeparator(null);
            while (from + count < total && count < maxCount) {
                AuditLog e = logs.get(from + count);
                String id = e.getEventId() != null ? e.getEventId() : String.valueOf(e.getId());
                gen.writeStartObject();
                gen.writeObjectFieldStart("index");
                gen.writeStringField("_index", writeTarget);
                gen.writeStringField("_id", id);
                gen.writeEndObject();
                gen.writeEndObject();
                gen.writeRaw('\n');
                docMapper.writeDocument(gen, e);
                gen.writeRaw('\n');
                count++;
                gen.flush(); // Jackson 内部有缓冲，必须先刷出才能拿到真实字节数
                if (out.size() >= maxBytes) {
                    break;
                }
            }
        } finally {
            gen.close();
        }
        out.write(NEWLINE); // bulk 要求末尾换行
        return new BulkChunk(out.toByteArray(), count, from + count);
    }

    /** 索引统计（供健康/监控接口） */
    public Map<String, Object> stats() {
        return Map.of(
                "indexedTotal", indexedTotal.get(),
                "failedTotal", failedTotal.get(),
                "retriedTotal", retriedTotal.get(),
                "bulkRequests", bulkRequests.get(),
                "bulkFailures", bulkFailures.get(),
                "bulkMsTotal", bulkMsTotal.get(),
                "bytesTotal", bytesTotal.get());
    }

    /** 一次 bulk 的组装结果：请求体、条数、下一条起始下标 */
    private record BulkChunk(byte[] body, int count, int nextIndex) {
    }
}
