package com.audit.concurrent;

import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.LockSupport;

/**
 * 【多线程优化】批量异步刷盘 Worker
 *
 * 流式接入 + 内存缓冲：日志先写 RingBuffer，Worker 攒批后批量持久化。
 * 双触发机制：达到批次大小 OR 到达 flush 间隔（默认 200ms），
 * 大幅降低 IOPS 与写入延迟，峰值 < 200ms。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class BatchFlushWorker {

    private final RingBuffer<Map<String, Object>> ringBuffer;
    private final ThreadPoolManager poolManager;
    private final BatchPersister persister;

    private final AtomicBoolean running = new AtomicBoolean(true);
    private volatile boolean stopping = false;
    private ScheduledExecutorService scheduler;
    private Future<?> drainTask;

    private static final int BATCH_SIZE = 500;
    private static final int FLUSH_INTERVAL_MS = 200;

    @PostConstruct
    public void start() {
        scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "batch-flush-timer"); t.setDaemon(true); return t;
        });
        // 专注的 drain 线程（虚拟线程）
        drainTask = poolManager.getWritePool().submit(this::drainLoop);
        // 定时 flush 兜底：即使未满批也按时刷盘，保证延迟上界
        scheduler.scheduleAtFixedRate(this::flush, FLUSH_INTERVAL_MS, FLUSH_INTERVAL_MS, TimeUnit.MILLISECONDS);
        log.info("批量刷盘 Worker 启动: batchSize={}, flushInterval={}ms", BATCH_SIZE, FLUSH_INTERVAL_MS);
    }

    /**
     * 监控循环：当缓冲接近满（使用率 > 80%）时主动触发 flush 削峰。
     * 注意：数据消费统一由 flush() 完成，此循环绝不自己 drain 丢弃数据。
     */
    private void drainLoop() {
        int consecutiveFailures = 0;
        while (running.get()) {
            try {
                if (ringBuffer.usage() > 0.8) {
                    boolean ok = flush();
                    if (ok) {
                        consecutiveFailures = 0;
                    } else {
                        consecutiveFailures = Math.min(consecutiveFailures + 1, 9);
                    }
                    // 后端持续故障时指数退避（5ms 上限 2s），避免空转打满 CPU
                    long backoff = (long) Math.min(
                            TimeUnit.MILLISECONDS.toNanos(5) * (1L << consecutiveFailures),
                            TimeUnit.SECONDS.toNanos(2));
                    LockSupport.parkNanos(backoff);
                } else {
                    // 由生产者在积压达到阈值时唤醒；超时 200ms 与定时 flush 对齐，
                    // 替代原来的 5ms 忙轮询（空闲时唤醒次数从 200/s 降到约 5/s）。
                    ringBuffer.awaitWork(FLUSH_INTERVAL_MS);
                    ringBuffer.clearSignals();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    /** 批量刷盘（攒批 -> 一次性持久化），返回本次是否成功（无数据视为成功） */
    public synchronized boolean flush() {
        List<Map<String, Object>> batch = new ArrayList<>(BATCH_SIZE);
        int n = ringBuffer.drain(BATCH_SIZE, batch::add);
        if (n <= 0) {
            return true;
        }
        long t0 = System.currentTimeMillis();
        try {
            // 修复 P1-8：持久化返回“失败项”，只回灌失败记录。
            // 原实现超时后整批回灌，已成功投递的记录会被重复入库。
            List<Map<String, Object>> failed = persister.persist(batch);
            if (failed == null || failed.isEmpty()) {
                log.debug("[批量刷盘] {} 条落库, 耗时 {}ms", n, System.currentTimeMillis() - t0);
                return true;
            }
            if (stopping) {
                log.error("停机阶段部分持久化失败，丢弃 {} 条日志", failed.size());
                return true;
            }
            int lost = 0;
            for (Map<String, Object> record : failed) {
                if (!ringBuffer.publish(record)) {
                    lost++;
                }
            }
            log.warn("[批量刷盘] {}/{} 条失败已回灌缓冲区，未能回灌 {} 条", failed.size(), n, lost);
            return false;
        } catch (Exception e) {
            // 关键修复：定时任务内异常会导致 scheduleAtFixedRate 永久停止，必须在此吞掉并回灌
            if (stopping) {
                // 停机阶段不再回灌，否则 Kafka 不可用时会反复超时导致关停挂起
                log.error("停机阶段持久化失败，丢弃 {} 条日志: {}", n, e.getMessage());
                return true;
            }
            log.error("批量持久化失败，{} 条日志回灌缓冲区: {}", n, e.getMessage(), e);
            int lost = 0;
            for (Map<String, Object> record : batch) {
                if (!ringBuffer.publish(record)) {
                    lost++;
                }
            }
            if (lost > 0) {
                log.error("缓冲区已满，{} 条日志无法回灌，已丢弃（请检查 Kafka/存储可用性）", lost);
            }
            return false;
        }
    }

    public Map<String, Object> metrics() {
        return Map.of("pending", ringBuffer.pending(), "usage", String.format("%.1f%%", ringBuffer.usage() * 100));
    }

    @PreDestroy
    public void stop() {
        running.set(false);
        stopping = true;
        if (drainTask != null) drainTask.cancel(true);
        if (scheduler != null) scheduler.shutdown();
        // 退出前尽可能排空缓冲区，避免停机丢日志。
        // 同时受批次数与总耗时双重限制：Kafka 不可用时不会让 shutdown 挂起几分钟。
        long deadline = System.currentTimeMillis() + 10_000;
        for (int i = 0; i < 200 && ringBuffer.pending() > 0 && System.currentTimeMillis() < deadline; i++) {
            flush();
        }
        long remaining = ringBuffer.pending();
        if (remaining > 0) {
            log.warn("停机时仍有 {} 条日志未落库", remaining);
        }
        log.info("批量刷盘 Worker 已停止");
    }

    /** 持久化接口（由存储层实现） */
    public interface BatchPersister {
        /**
         * 批量持久化。
         *
         * @return 失败记录列表（空表示全部成功）；整体性故障可抛异常，由调用方整批回灌
         */
        List<Map<String, Object>> persist(List<Map<String, Object>> batch);
    }
}
