package com.audit.concurrent;

import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 【多线程优化】专用线程池管理器
 *
 * 核心优化：
 * 1. JDK21 虚拟线程（Virtual Thread）—— 高并发 I/O 场景下低成本并发
 * 2. 线程池隔离 —— 解析/压缩/写入/索引/推送/情报匹配各自独立，避免相互阻塞
 * 3. 合理并行度 —— 基于 CPU 核心数，避免线程过多导致 CPU 飙至 90%
 * 4. 有界队列 + 拒绝策略 —— 防止峰值写入把内存打爆
 *
 * <p>PERF-02：虚拟线程池同样使用有界并发 + 有界队列（ThreadPoolExecutor + 虚拟线程工厂），
 * 队列满时快速拒绝并累计 rejected 指标，避免无界堆积 OOM。</p>
 * <p>PERF-03：新增独立 tiMatchPool 供威胁情报匹配使用，避免与 alertPool 争抢导致饥饿。</p>
 * <p>OPT-K1/K2：新增 consumeEnrichPool（消费侧解析/实体转换 CPU 密集，CallerRuns 兜底不丢日志）
 * 与 consumeDetectPool（落库后实时检测，有界 + 快速拒绝计数），把这两类工作从 Kafka 消费线程
 * 与 alertPool 中剥离：消费线程只承担同步批量落库，解析与检测按批并行/合并提交。</p>
 */
@Slf4j
@Component
public class ThreadPoolManager {

    private final int cores = Runtime.getRuntime().availableProcessors();
    private final List<ExecutorService> managedPools = new ArrayList<>();
    /** 有界池拒绝次数（pool metric key -> counter） */
    private final ConcurrentHashMap<String, AtomicLong> rejectedCounters = new ConcurrentHashMap<>();

    /** 解析线程池（CPU 密集）：并行度 = CPU 核数 */
    private ExecutorService parsePool;
    /** 压缩线程池（CPU 密集）：并行度 = CPU 核数 */
    private ExecutorService compressPool;
    /** 写入线程池（I/O 密集）：有界并发虚拟线程 */
    private ExecutorService writePool;
    /** 延迟索引线程池（低峰执行）：并行度 = CPU/2 */
    private ExecutorService indexPool;
    /** SSE 推送线程池（高并发长连接）：有界并发虚拟线程 */
    private ExecutorService ssePool;
    /** 告警规则评估线程池：有界队列 + 拒绝策略 */
    private ExecutorService alertPool;
    /** 大屏/报表聚合线程池（DB I/O 密集）：有界并发虚拟线程 */
    private ExecutorService aggregatePool;
    /** 外部通知分发线程池（webhook/短信等 I/O）：有界并发虚拟线程 */
    private ExecutorService notifyPool;
    /** 威胁情报匹配线程池（PERF-03）：独立有界队列，避免与告警评估互相饥饿 */
    private ExecutorService tiMatchPool;
    /** OPT-K1：消费侧解析补全 + 实体转换（CPU 密集），CallerRuns 兜底保证不丢日志 */
    private ExecutorService consumeEnrichPool;
    /** OPT-K2：落库后实时行为基线/UEBA 检测（尽力而为），有界 + 快速拒绝计数 */
    private ExecutorService consumeDetectPool;

    // 虚拟线程池有界并发/队列配置（可用 application.yml 覆盖；默认值保守）
    @Value("${audit.pool.write.max-concurrency:64}")
    int writeMaxConcurrency = 64;
    @Value("${audit.pool.write.queue-capacity:512}")
    int writeQueueCapacity = 512;
    @Value("${audit.pool.sse.max-concurrency:32}")
    int sseMaxConcurrency = 32;
    @Value("${audit.pool.sse.queue-capacity:256}")
    int sseQueueCapacity = 256;
    @Value("${audit.pool.aggregate.max-concurrency:16}")
    int aggregateMaxConcurrency = 16;
    @Value("${audit.pool.aggregate.queue-capacity:128}")
    int aggregateQueueCapacity = 128;
    @Value("${audit.pool.notify.max-concurrency:16}")
    int notifyMaxConcurrency = 16;
    @Value("${audit.pool.notify.queue-capacity:128}")
    int notifyQueueCapacity = 128;
    /** 0 表示按 CPU 核数回落 Math.max(2, cores) */
    @Value("${audit.pool.alert.threads:0}")
    int alertThreads = 0;
    @Value("${audit.pool.alert.queue-capacity:10000}")
    int alertQueueCapacity = 10000;
    /** OPT-K1：0 表示按 CPU 核数回落 Math.max(2, cores/2) */
    @Value("${audit.pool.consume-enrich.threads:0}")
    int consumeEnrichThreads = 0;
    @Value("${audit.pool.consume-enrich.queue-capacity:4096}")
    int consumeEnrichQueueCapacity = 4096;
    /** OPT-K2：0 表示按 CPU 核数回落 Math.max(2, cores/2) */
    @Value("${audit.pool.consume-detect.threads:0}")
    int consumeDetectThreads = 0;
    @Value("${audit.pool.consume-detect.queue-capacity:2048}")
    int consumeDetectQueueCapacity = 2048;

    @PostConstruct
    public void init() {
        parsePool = newFixed("log-parse", cores, new LinkedBlockingQueue<>(2000));
        compressPool = newFixed("log-compress", cores, new LinkedBlockingQueue<>(2000));
        writePool = newBoundedVirtual("write", writeMaxConcurrency, writeQueueCapacity);
        indexPool = newFixed("index-build", Math.max(2, cores / 2), new LinkedBlockingQueue<>(5000));
        ssePool = newBoundedVirtual("sse", sseMaxConcurrency, sseQueueCapacity);
        // 告警评估原为“每条日志一个虚拟线程”，流量洪峰时会瞬间创建海量线程并拖垮 Redis/DB；
        // 改为有界队列限制内存占用。队列满时由 RuleEngine 丢弃该次评估并计数，
        // 不能像采集池那样 CallerRuns 到 Netty I/O 线程上（Redis 阻塞会拖垮整个接收链路）。
        int alertConcurrency = alertThreads > 0 ? alertThreads : Math.max(2, cores);
        int alertQueue = Math.max(100, alertQueueCapacity);
        alertPool = newFixed("alert-eval", alertConcurrency, new LinkedBlockingQueue<>(alertQueue),
                new ThreadPoolExecutor.AbortPolicy());
        // 聚合与外部通知都是 I/O 等待型任务，用有界虚拟线程与 CPU 池隔离：
        // 原实现大屏聚合挤占 parsePool，通知 webhook 挤占 alertPool，会相互拖慢。
        aggregatePool = newBoundedVirtual("aggregate", aggregateMaxConcurrency, aggregateQueueCapacity);
        notifyPool = newBoundedVirtual("notify", notifyMaxConcurrency, notifyQueueCapacity);
        // 威胁情报匹配独立池：与告警/检测解耦，避免大量匹配任务占满 alertPool 造成告警饥饿
        tiMatchPool = newFixedTracked("ti-match", "tiMatch", Math.max(2, cores / 2),
                new LinkedBlockingQueue<>(5000));
        // OPT-K1：消费侧解析/转换是纯 CPU，独立池让 Kafka 消费线程只做同步批量落库；
        // CallerRunsPolicy 保证队列满时由消费线程自己执行，绝不因拒绝丢日志。
        int enrichConcurrency = consumeEnrichThreads > 0 ? consumeEnrichThreads : Math.max(2, cores / 2);
        int enrichQueue = Math.max(128, consumeEnrichQueueCapacity);
        consumeEnrichPool = newFixed("consume-enrich", enrichConcurrency,
                new LinkedBlockingQueue<>(enrichQueue), new ThreadPoolExecutor.CallerRunsPolicy());
        // OPT-K2：检测是尽力而为，有界快速拒绝并计数，避免检测任务反向拖垮落库
        int detectConcurrency = consumeDetectThreads > 0 ? consumeDetectThreads : Math.max(2, cores / 2);
        int detectQueue = Math.max(128, consumeDetectQueueCapacity);
        consumeDetectPool = newFixedTracked("consume-detect", "consumeDetect", detectConcurrency,
                new LinkedBlockingQueue<>(detectQueue));
        log.info("线程池初始化完成: CPU核数={}, 解析={}, 压缩={}, 索引={}, 告警={}/队列{}, 情报匹配={}, "
                        + "消费解析={}/队列{}, 消费检测={}/队列{}, "
                        + "写入/推送/聚合/通知=有界虚拟线程({}/{}/{}/{})",
                cores, cores, cores, Math.max(2, cores / 2), alertConcurrency, alertQueue,
                Math.max(2, cores / 2), enrichConcurrency, enrichQueue, detectConcurrency, detectQueue,
                writeMaxConcurrency, sseMaxConcurrency,
                aggregateMaxConcurrency, notifyMaxConcurrency);
    }

    private ExecutorService newFixed(String name, int threads, BlockingQueue<Runnable> queue) {
        // 默认背压：队列满时由调用线程执行，削峰
        return newFixed(name, threads, queue, new ThreadPoolExecutor.CallerRunsPolicy());
    }

    private ExecutorService newFixed(String name, int threads, BlockingQueue<Runnable> queue,
                                     RejectedExecutionHandler handler) {
        AtomicInteger n = new AtomicInteger();
        ThreadPoolExecutor pool = new ThreadPoolExecutor(
                threads, threads, 60L, TimeUnit.SECONDS, queue,
                r -> {
                    Thread t = new Thread(r, name + "-" + n.incrementAndGet());
                    t.setDaemon(true);
                    return t;
                },
                handler
        );
        managedPools.add(pool);
        return pool;
    }

    /** 带拒绝计数的固定线程池（队列满快速拒绝并计入 metrics） */
    private ExecutorService newFixedTracked(String name, String metricsKey, int threads,
                                            BlockingQueue<Runnable> queue) {
        AtomicLong rejected = new AtomicLong();
        rejectedCounters.put(metricsKey, rejected);
        return newFixed(name, threads, queue, (r, executor) -> {
            rejected.incrementAndGet();
            throw new RejectedExecutionException("线程池已饱和: " + name
                    + " (active=" + executor.getActiveCount() + ", queue=" + executor.getQueue().size() + ")");
        });
    }

    /**
     * 有界并发虚拟线程池：固定并发上限 + 有界队列 + 队列满快速拒绝并计数。
     * 虚拟线程作为工作线程，既保留低开销又避免无界创建/堆积。
     */
    private ExecutorService newBoundedVirtual(String name, int maxConcurrency, int queueCapacity) {
        int max = Math.max(1, maxConcurrency);
        int qcap = Math.max(1, queueCapacity);
        AtomicLong rejected = new AtomicLong();
        rejectedCounters.put(name, rejected);
        ThreadFactory vf = Thread.ofVirtual().name(name + "-", 1).factory();
        ThreadPoolExecutor pool = new ThreadPoolExecutor(
                max, max, 0L, TimeUnit.MILLISECONDS,
                new LinkedBlockingQueue<>(qcap),
                vf,
                (r, executor) -> {
                    rejected.incrementAndGet();
                    throw new RejectedExecutionException("虚拟线程池已饱和: " + name
                            + " (active=" + executor.getActiveCount() + ", queue=" + executor.getQueue().size() + ")");
                });
        managedPools.add(pool);
        log.debug("创建有界虚拟线程池: {} maxConcurrency={}, queueCapacity={}", name, max, qcap);
        return pool;
    }

    public ExecutorService getParsePool() { return parsePool; }
    public ExecutorService getCompressPool() { return compressPool; }
    public ExecutorService getWritePool() { return writePool; }
    public ExecutorService getIndexPool() { return indexPool; }
    public ExecutorService getSsePool() { return ssePool; }
    public ExecutorService getAlertPool() { return alertPool; }
    public ExecutorService getAggregatePool() { return aggregatePool; }
    public ExecutorService getNotifyPool() { return notifyPool; }
    /** PERF-03：威胁情报匹配独立线程池 */
    public ExecutorService getTiMatchPool() { return tiMatchPool; }
    /** OPT-K1：消费侧解析补全 / 实体转换线程池（CallerRuns 兜底） */
    public ExecutorService getConsumeEnrichPool() { return consumeEnrichPool; }
    /** OPT-K2：消费落库后实时检测线程池（有界快速拒绝） */
    public ExecutorService getConsumeDetectPool() { return consumeDetectPool; }

    /** 线程池监控数据（active/queue/rejected 等） */
    public java.util.Map<String, Object> metrics() {
        java.util.Map<String, Object> m = new java.util.LinkedHashMap<>();
        if (parsePool instanceof ThreadPoolExecutor p) m.put("parse", poolInfo("parse", p));
        if (compressPool instanceof ThreadPoolExecutor p) m.put("compress", poolInfo("compress", p));
        if (indexPool instanceof ThreadPoolExecutor p) m.put("index", poolInfo("index", p));
        if (alertPool instanceof ThreadPoolExecutor p) m.put("alert", poolInfo("alert", p));
        if (tiMatchPool instanceof ThreadPoolExecutor p) m.put("tiMatch", poolInfo("tiMatch", p));
        // 兼容旧字段（前端/大屏展示字符串），有界池详细指标另用 *Pool 键暴露
        m.put("write", "virtual-thread");
        m.put("sse", "virtual-thread");
        m.put("aggregate", "virtual-thread");
        m.put("notify", "virtual-thread");
        if (writePool instanceof ThreadPoolExecutor p) m.put("writePool", poolInfo("write", p));
        if (ssePool instanceof ThreadPoolExecutor p) m.put("ssePool", poolInfo("sse", p));
        if (aggregatePool instanceof ThreadPoolExecutor p) m.put("aggregatePool", poolInfo("aggregate", p));
        if (notifyPool instanceof ThreadPoolExecutor p) m.put("notifyPool", poolInfo("notify", p));
        // OPT-K1/K2：新池的 queue/active/rejected 由 PrometheusMetricsController 统一暴露
        if (consumeEnrichPool instanceof ThreadPoolExecutor p) m.put("consumeEnrich", poolInfo("consume-enrich", p));
        if (consumeDetectPool instanceof ThreadPoolExecutor p) m.put("consumeDetect", poolInfo("consumeDetect", p));
        m.put("cpuCores", cores);
        return m;
    }

    private java.util.Map<String, Object> poolInfo(String name, ThreadPoolExecutor p) {
        java.util.Map<String, Object> info = new java.util.LinkedHashMap<>();
        info.put("active", p.getActiveCount());
        info.put("poolSize", p.getPoolSize());
        info.put("queue", p.getQueue().size());
        info.put("completed", p.getCompletedTaskCount());
        AtomicLong rejected = rejectedCounters.get(name);
        if (rejected != null) {
            info.put("rejected", rejected.get());
        }
        return info;
    }

    /** 指定池累计拒绝次数（不存在返回 0） */
    public long rejectedCount(String name) {
        AtomicLong a = rejectedCounters.get(name);
        return a == null ? 0L : a.get();
    }

    @PreDestroy
    public void shutdown() {
        managedPools.forEach(ExecutorService::shutdown);
        // 优雅停机：给在途的写入/推送任务留出收尾时间，超时再强制中断
        long deadline = System.currentTimeMillis() + 5000L;
        for (ExecutorService pool : managedPools) {
            try {
                long remain = Math.max(0L, deadline - System.currentTimeMillis());
                if (!pool.awaitTermination(remain, TimeUnit.MILLISECONDS)) {
                    pool.shutdownNow();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                pool.shutdownNow();
            }
        }
        log.info("线程池已关闭");
    }
}
