package com.audit.concurrent;

import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 【多线程优化】专用线程池管理器
 *
 * 核心优化：
 * 1. JDK21 虚拟线程（Virtual Thread）—— 高并发 I/O 场景下百万级线程，几乎零开销
 * 2. 线程池隔离 —— 解析/压缩/写入/索引/推送各自独立，避免相互阻塞
 * 3. 合理并行度 —— 基于 CPU 核心数，避免线程过多导致 CPU 飙至 90%
 * 4. 有界队列 + 拒绝策略 —— 防止峰值写入把内存打爆
 */
@Slf4j
@Component
public class ThreadPoolManager {

    private final int cores = Runtime.getRuntime().availableProcessors();
    private final List<ExecutorService> managedPools = new ArrayList<>();

    /** 解析线程池（CPU 密集）：并行度 = CPU 核数 */
    private ExecutorService parsePool;
    /** 压缩线程池（CPU 密集）：并行度 = CPU 核数 */
    private ExecutorService compressPool;
    /** 写入线程池（I/O 密集）：虚拟线程 */
    private ExecutorService writePool;
    /** 延迟索引线程池（低峰执行）：并行度 = CPU/2 */
    private ExecutorService indexPool;
    /** SSE 推送线程池（高并发长连接）：虚拟线程 */
    private ExecutorService ssePool;
    /** 告警规则评估线程池：有界队列 + CallerRuns 背压 */
    private ExecutorService alertPool;
    /** 大屏/报表聚合线程池（DB I/O 密集）：虚拟线程，避免占用解析 CPU 池 */
    private ExecutorService aggregatePool;
    /** 外部通知分发线程池（webhook/短信等 I/O）：虚拟线程，避免阻塞规则评估 */
    private ExecutorService notifyPool;

    @PostConstruct
    public void init() {
        parsePool = newFixed("log-parse", cores, new LinkedBlockingQueue<>(2000));
        compressPool = newFixed("log-compress", cores, new LinkedBlockingQueue<>(2000));
        writePool = newVirtual("log-write");
        indexPool = newFixed("index-build", Math.max(2, cores / 2), new LinkedBlockingQueue<>(5000));
        ssePool = newVirtual("sse-push");
        // 告警评估原为“每条日志一个虚拟线程”，流量洪峰时会瞬间创建海量线程并拖垮 Redis/DB；
        // 改为有界队列限制内存占用。队列满时由 RuleEngine 丢弃该次评估并计数，
        // 不能像采集池那样 CallerRuns 到 Netty I/O 线程上（Redis 阻塞会拖垮整个接收链路）。
        alertPool = newFixed("alert-eval", Math.max(2, cores), new LinkedBlockingQueue<>(10000),
                new ThreadPoolExecutor.AbortPolicy());
        // 聚合与外部通知都是 I/O 等待型任务，用虚拟线程与 CPU 池隔离：
        // 原实现大屏聚合挤占 parsePool，通知 webhook 挤占 alertPool，会相互拖慢。
        aggregatePool = newVirtual("aggregate");
        notifyPool = newVirtual("notify");
        log.info("线程池初始化完成: CPU核数={}, 解析={}, 压缩={}, 索引={}, 告警={}, 写入/推送/聚合/通知=虚拟线程",
                cores, cores, cores, Math.max(2, cores / 2), Math.max(2, cores));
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

    /** JDK21 虚拟线程工厂：每个任务一个虚拟线程，高并发低成本 */
    private ExecutorService newVirtual(String name) {
        ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor();
        managedPools.add(pool);
        log.debug("创建虚拟线程池: {}", name);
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

    /** 线程池监控数据 */
    public java.util.Map<String, Object> metrics() {
        java.util.Map<String, Object> m = new java.util.LinkedHashMap<>();
        if (parsePool instanceof ThreadPoolExecutor p) m.put("parse", poolInfo(p));
        if (compressPool instanceof ThreadPoolExecutor p) m.put("compress", poolInfo(p));
        if (indexPool instanceof ThreadPoolExecutor p) m.put("index", poolInfo(p));
        if (alertPool instanceof ThreadPoolExecutor p) m.put("alert", poolInfo(p));
        m.put("write", "virtual-thread");
        m.put("sse", "virtual-thread");
        m.put("aggregate", "virtual-thread");
        m.put("notify", "virtual-thread");
        m.put("cpuCores", cores);
        return m;
    }

    private java.util.Map<String, Object> poolInfo(ThreadPoolExecutor p) {
        return java.util.Map.of(
                "active", p.getActiveCount(),
                "poolSize", p.getPoolSize(),
                "queue", p.getQueue().size(),
                "completed", p.getCompletedTaskCount());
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
