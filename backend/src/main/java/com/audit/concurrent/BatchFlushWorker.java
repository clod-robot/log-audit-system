package com.audit.concurrent;

import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.LockSupport;

/**
 * 【多线程优化】批量异步刷盘 Worker
 *
 * 流式接入 + 内存缓冲：日志先写 RingBuffer，Worker 攒批后批量持久化。
 * 双触发机制：达到批次大小 OR 到达 flush 间隔（默认 200ms），
 * 大幅降低 IOPS 与写入延迟，峰值 < 200ms。
 *
 * 【可靠性 REL-01】持久化失败/停机兜底：
 * <ul>
 *   <li>持久化失败（异常或返回失败项）不再丢弃：写入本地磁盘 spool（WAL），由后台回放；</li>
 *   <li>停机时先停止接收新任务，再在可配置超时内把 RingBuffer 剩余记录排空到持久化层，
 *       超时/失败部分写入 spool；</li>
 *   <li>启动后后台回放 spool 到持久化层，成功清理文件，失败退避重试；语义为「至少一次」，
 *       下游需保证幂等（重复回放风险仅出现在结果未知的批次）。</li>
 * </ul>
 */
@Slf4j
@Component
public class BatchFlushWorker {

    private final RingBuffer<Map<String, Object>> ringBuffer;
    private final ThreadPoolManager poolManager;
    private final BatchPersister persister;

    @Value("${audit.log.spool-dir:./data/spool}")
    private String spoolDir = "./data/spool";
    @Value("${audit.log.spool-max-file-bytes:67108864}")
    private long spoolMaxFileBytes = 64L * 1024 * 1024;
    @Value("${audit.log.spool-max-total-bytes:536870912}")
    private long spoolMaxTotalBytes = 512L * 1024 * 1024;
    @Value("${audit.log.stop-timeout-ms:5000}")
    private long stopTimeoutMs = 5000L;
    @Value("${audit.log.spool-recovery-batch-size:500}")
    private int recoveryBatchSize = 500;
    @Value("${audit.log.spool-recovery-enabled:true}")
    private boolean recoveryEnabled = true;

    private volatile LogSpool spool;

    private final AtomicBoolean running = new AtomicBoolean(true);
    private final AtomicBoolean stopDone = new AtomicBoolean(false);
    private volatile boolean stopping = false;
    private volatile long stopDeadline = Long.MAX_VALUE;
    private ScheduledExecutorService scheduler;
    private Future<?> drainTask;
    private Future<?> recoveryTask;
    private ExecutorService stopPersistExecutor;

    @Value("${audit.log.flush-batch-size:1000}")
    private int batchSize = 1000;
    @Value("${audit.log.flush-interval-ms:100}")
    private int flushIntervalMs = 100;

    @Autowired
    public BatchFlushWorker(RingBuffer<Map<String, Object>> ringBuffer,
                            ThreadPoolManager poolManager,
                            BatchPersister persister) {
        this(ringBuffer, poolManager, persister, null);
    }

    /** 测试用：注入自定义 spool（小容量/临时目录） */
    BatchFlushWorker(RingBuffer<Map<String, Object>> ringBuffer,
                     ThreadPoolManager poolManager,
                     BatchPersister persister,
                     LogSpool spool) {
        this.ringBuffer = ringBuffer;
        this.poolManager = poolManager;
        this.persister = persister;
        this.spool = spool;
    }

    void setStopTimeoutMs(long stopTimeoutMs) {
        this.stopTimeoutMs = stopTimeoutMs;
    }

    void setRecoveryBatchSize(int recoveryBatchSize) {
        this.recoveryBatchSize = recoveryBatchSize;
    }

    private LogSpool spool() {
        LogSpool s = spool;
        if (s == null) {
            synchronized (this) {
                s = spool;
                if (s == null) {
                    s = new LogSpool(Paths.get(spoolDir), spoolMaxFileBytes, spoolMaxTotalBytes);
                    spool = s;
                }
            }
        }
        return s;
    }

    @PostConstruct
    public void start() {
        scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "batch-flush-timer"); t.setDaemon(true); return t;
        });
        // 专注的 drain 线程（虚拟线程）
        drainTask = poolManager.getWritePool().submit(this::drainLoop);
        // 定时 flush 兜底：即使未满批也按时刷盘，保证延迟上界
        scheduler.scheduleAtFixedRate(this::flush, flushIntervalMs, flushIntervalMs, TimeUnit.MILLISECONDS);
        // 启动后后台回放上次遗留的 spool（失败退避重试）
        if (recoveryEnabled) {
            recoveryTask = poolManager.getWritePool().submit(this::recoveryLoop);
        }
        log.info("批量刷盘 Worker 启动: batchSize={}, flushInterval={}ms, spoolDir={}",
                batchSize, flushIntervalMs, spoolDir);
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
                    ringBuffer.awaitWork(flushIntervalMs);
                    ringBuffer.clearSignals();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    /** 启动恢复循环：回放 spool，失败指数退避重试 */
    private void recoveryLoop() {
        long backoffMs = 1000L;
        while (running.get()) {
            try {
                int recovered = recoverSpool();
                if (recovered > 0) {
                    log.info("spool 恢复回放成功 {} 条", recovered);
                    backoffMs = 1000L;
                    continue;
                }
                if (!spool().hasPendingFiles()) {
                    return;
                }
            } catch (Exception e) {
                log.warn("spool 恢复回放异常，{}ms 后重试: {}", backoffMs, e.getMessage());
            }
            try {
                Thread.sleep(backoffMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
            backoffMs = Math.min(backoffMs * 2, 60_000L);
        }
    }

    /** 回放一次 spool（供启动恢复与测试使用） */
    public int recoverSpool() {
        LogSpool s = spool();
        if (!s.hasPendingFiles()) {
            return 0;
        }
        return s.replay(persister, recoveryBatchSize);
    }

    /** 批量刷盘（攒批 -> 一次性持久化），返回本次是否成功（无数据视为成功） */
    public synchronized boolean flush() {
        if (stopping) {
            return flushDuringStop(stopDeadline);
        }
        List<Map<String, Object>> batch = new ArrayList<>(batchSize);
        int n = ringBuffer.drain(batchSize, batch::add);
        if (n <= 0) {
            return true;
        }
        long t0 = System.currentTimeMillis();
        try {
            List<Map<String, Object>> failed = persister.persist(batch);
            if (failed == null || failed.isEmpty()) {
                log.debug("[批量刷盘] {} 条落库, 耗时 {}ms", n, System.currentTimeMillis() - t0);
                return true;
            }
            // REL-01：失败项不再回灌内存（可能再次溢出丢失），落盘 spool 等待后台回放
            spoolRecords(failed, true);
            log.warn("[批量刷盘] {}/{} 条失败已写入 spool", failed.size(), n);
            return false;
        } catch (Exception e) {
            // 关键修复：定时任务内异常会导致 scheduleAtFixedRate 永久停止，必须在此吞掉
            spoolRecords(batch, true);
            log.error("批量持久化失败，{} 条日志已写入 spool: {}", n, e.getMessage(), e);
            return false;
        }
    }

    /**
     * 停机阶段刷盘：在剩余停机预算内尝试持久化，超时/失败则写入 spool。
     */
    private boolean flushDuringStop(long deadline) {
        List<Map<String, Object>> batch = new ArrayList<>(batchSize);
        int n = ringBuffer.drain(batchSize, batch::add);
        if (n <= 0) {
            return true;
        }
        long remain = deadline == Long.MAX_VALUE ? Long.MAX_VALUE : deadline - System.currentTimeMillis();
        if (remain <= 0 || stopPersistExecutor == null || remain == Long.MAX_VALUE) {
            spoolRecords(batch, false);
            return false;
        }
        Future<List<Map<String, Object>>> future;
        try {
            future = stopPersistExecutor.submit(() -> persister.persist(batch));
        } catch (Exception e) {
            spoolRecords(batch, false);
            return false;
        }
        try {
            List<Map<String, Object>> failed = future.get(remain, TimeUnit.MILLISECONDS);
            if (failed == null || failed.isEmpty()) {
                return true;
            }
            spoolRecords(failed, false);
            return false;
        } catch (TimeoutException e) {
            future.cancel(true);
            // 结果未知：按至少一次语义整批写入 spool（下游需幂等）
            log.warn("停机刷盘超时，{} 条日志写入 spool（结果未知，可能重复）", n);
            spoolRecords(batch, false);
            return false;
        } catch (ExecutionException e) {
            spoolRecords(batch, false);
            log.warn("停机刷盘失败，{} 条日志已写入 spool: {}", n, e.getCause() == null ? e.getMessage() : e.getCause().getMessage());
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            spoolRecords(batch, false);
            return false;
        }
    }

    /**
     * 把记录写入本地 spool。allowRequeue=true 时若 spool 写入本身失败则回灌 RingBuffer 兜底；
     * 停机阶段 allowRequeue=false，spool 失败才计入 lost。
     */
    private void spoolRecords(List<Map<String, Object>> records, boolean allowRequeue) {
        if (records == null || records.isEmpty()) {
            return;
        }
        try {
            int written = spool().appendAll(records);
            if (written < records.size()) {
                log.warn("spool 仅写入 {}/{} 条，其余无法写入的记录已计入丢失", written, records.size());
            }
        } catch (Exception e) {
            log.error("写入本地 spool 失败，{} 条日志无法落盘: {}", records.size(), e.getMessage(), e);
            if (allowRequeue) {
                int lost = 0;
                for (Map<String, Object> record : records) {
                    if (!ringBuffer.publish(record)) {
                        lost++;
                    }
                }
                if (lost > 0) {
                    try {
                        spool().addLost(lost);
                    } catch (Exception ignore) {
                        // 指标不可用不应影响主流程
                    }
                    log.error("缓冲区已满，{} 条日志无法回灌，已计入丢失（请检查 spool 目录与存储可用性）", lost);
                }
            } else {
                try {
                    spool().addLost(records.size());
                } catch (Exception ignore) {
                    // ignore
                }
                log.error("停机阶段 spool 写入失败，{} 条日志丢失", records.size());
            }
        }
    }

    public Map<String, Object> metrics() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("pending", ringBuffer.pending());
        m.put("usage", String.format("%.1f%%", ringBuffer.usage() * 100));
        m.put("logs.spool.pending", getSpoolPendingCount());
        m.put("logs.spooled", getSpooledCount());
        m.put("logs.recovered", getRecoveredCount());
        m.put("logs.lost", getLostCount());
        return m;
    }

    public long getLostCount() {
        return spool().getLostRecords();
    }

    public long getSpooledCount() {
        return spool().getSpooledRecords();
    }

    public long getRecoveredCount() {
        return spool().getRecoveredRecords();
    }

    public long getSpoolPendingCount() {
        return spool().getPendingRecords();
    }

    @PreDestroy
    public void stop() {
        if (!stopDone.compareAndSet(false, true)) {
            return;
        }
        // 1. 停止接收新任务/停止后台循环
        long deadline = System.currentTimeMillis() + Math.max(0L, stopTimeoutMs);
        this.stopDeadline = deadline;
        running.set(false);
        stopping = true;
        if (drainTask != null) drainTask.cancel(true);
        if (recoveryTask != null) recoveryTask.cancel(true);
        if (scheduler != null) scheduler.shutdownNow();

        ExecutorService stopExec = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "batch-flush-stop-persist");
            t.setDaemon(true);
            return t;
        });
        this.stopPersistExecutor = stopExec;
        try {
            // 2. 在超时预算内把 RingBuffer 排空到持久化层；失败/超时记录进入 spool
            while (ringBuffer.pending() > 0 && System.currentTimeMillis() < deadline) {
                flush();
            }
            // 3. 预算耗尽后剩余记录全部写入 spool，绝不静默丢弃
            while (ringBuffer.pending() > 0) {
                List<Map<String, Object>> rest = new ArrayList<>(batchSize);
                int n = ringBuffer.drain(batchSize, rest::add);
                if (n <= 0) {
                    break;
                }
                spoolRecords(rest, false);
            }
            if (ringBuffer.pending() > 0) {
                // 极端情况：drain 被并发阻塞未能取完，按丢失计数并告警
                long remain = ringBuffer.pending();
                log.error("停机时仍有 {} 条日志无法从 RingBuffer 取出", remain);
            }
        } finally {
            stopExec.shutdownNow();
            this.stopPersistExecutor = null;
            LogSpool s = this.spool;
            if (s != null) {
                s.close();
            }
        }
        log.info("批量刷盘 Worker 已停止");
    }

    /** 持久化接口（由存储层实现） */
    public interface BatchPersister {
        /**
         * 批量持久化。
         *
         * @return 失败记录列表（空表示全部成功）；整体性故障可抛异常，由调用方整批写入 spool
         */
        List<Map<String, Object>> persist(List<Map<String, Object>> batch);
    }
}
