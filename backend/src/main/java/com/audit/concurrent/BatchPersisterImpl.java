package com.audit.concurrent;

import com.audit.kafka.LogProducer;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/**
 * 批量持久化实现：批量写入 Kafka(audit-normalized)，由后端 LogConsumer 消费落 MySQL
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class BatchPersisterImpl implements BatchFlushWorker.BatchPersister {

    private final LogProducer logProducer;
    private final MetricsCollector metrics;

    /** 单批等待 Kafka 确认的超时时间：超时视为失败，由 BatchFlushWorker 回灌重试 */
    private static final long SEND_TIMEOUT_MS = 10_000;

    @Override
    public List<Map<String, Object>> persist(List<Map<String, Object>> batch) {
        List<CompletableFuture<?>> futures = new ArrayList<>(batch.size());
        for (Map<String, Object> record : batch) {
            futures.add(logProducer.sendAsync(
                    "audit-normalized", String.valueOf(record.get("fingerprint")), record));
        }
        // 原实现 fire-and-forget：Kafka 不可用时日志被静默丢弃。这里等待确认，只回灌真正失败的记录。
        long deadline = System.currentTimeMillis() + SEND_TIMEOUT_MS;
        try {
            CompletableFuture.allOf(futures.toArray(new CompletableFuture[0]))
                    .get(SEND_TIMEOUT_MS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("批量写入 Kafka 被中断，保留批次重试", e);
        } catch (Exception e) {
            // 单条失败或整体超时：继续在剩余时限内等待未完成项，尽量把“已成功但判定时未完成”的记录排除
            long remain = deadline - System.currentTimeMillis();
            for (CompletableFuture<?> f : futures) {
                if (!f.isDone() && remain > 0) {
                    try {
                        f.get(remain, TimeUnit.MILLISECONDS);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        throw new IllegalStateException("批量写入 Kafka 被中断，保留批次重试", ie);
                    } catch (Exception ignore) {
                        // 单条失败/超时：下方统一归类
                    }
                    remain = deadline - System.currentTimeMillis();
                }
            }
        }

        // 修复 P1-8：逐条判定，仅返回失败记录（超时/异常），已确认成功的绝不再回灌
        List<Map<String, Object>> failed = new ArrayList<>();
        int succeeded = 0;
        for (int i = 0; i < futures.size(); i++) {
            CompletableFuture<?> f = futures.get(i);
            if (f.isDone() && !f.isCompletedExceptionally() && !f.isCancelled()) {
                succeeded++;
            } else {
                failed.add(batch.get(i));
            }
        }
        if (succeeded > 0) {
            metrics.add("logs.persisted", succeeded);
        }
        if (!failed.isEmpty()) {
            log.warn("批量持久化部分失败: 成功 {} 条, 失败 {} 条（仅失败项回灌）", succeeded, failed.size());
        } else {
            log.debug("批量持久化 {} 条 -> Kafka", batch.size());
        }
        return failed;
    }
}
