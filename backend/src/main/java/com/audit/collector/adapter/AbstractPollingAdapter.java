package com.audit.collector.adapter;

import com.audit.collector.core.CollectStatsService;
import com.audit.collector.core.DatasourceConfigParser;
import com.audit.collector.core.IngestPipeline;
import com.audit.collector.entity.CollectDatasource;
import com.audit.collector.spi.LogSourceAdapter;
import com.fasterxml.jackson.databind.JsonNode;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;

/**
 * 主动采集适配器基类（模板方法）：
 * 统一处理调度、异常计数、停止与幂等启动，子类只实现 {@link #poll} 的协议细节。
 */
@Slf4j
public abstract class AbstractPollingAdapter implements LogSourceAdapter {

    protected final IngestPipeline pipeline;
    protected final CollectStatsService statsService;
    protected final DatasourceConfigParser configParser;

    private final Map<Long, ScheduledFuture<?>> tasks = new ConcurrentHashMap<>();
    /** 调度线程只负责投递，不执行可能阻塞的 poll */
    private final ScheduledExecutorService scheduler;
    /** 采集执行器（虚拟线程）：采集是网络 I/O 等待型任务，不应占用调度线程 */
    private final ExecutorService workers;
    /** 每适配器的并发采集上限，防止同时打开过多连接 */
    private final Semaphore permits;

    protected AbstractPollingAdapter(IngestPipeline pipeline, CollectStatsService statsService,
                                     DatasourceConfigParser configParser) {
        this.pipeline = pipeline;
        this.statsService = statsService;
        this.configParser = configParser;
        int poolSize = Math.max(2, Runtime.getRuntime().availableProcessors() / 2);
        this.scheduler = Executors.newScheduledThreadPool(Math.max(1, Math.min(2, poolSize)), r -> {
            Thread t = new Thread(r, "collect-" + protocolName() + "-scheduler");
            t.setDaemon(true);
            return t;
        });
        this.workers = Executors.newVirtualThreadPerTaskExecutor();
        this.permits = new Semaphore(poolSize);
    }

    protected abstract String protocolName();

    /** 单次采集逻辑（可能阻塞，由调度线程执行） */
    protected abstract void poll(CollectDatasource ds, JsonNode cfg) throws Exception;

    /** 默认轮询间隔，子类可覆盖 */
    protected int defaultIntervalSec() {
        return 60;
    }

    @Override
    public void start(CollectDatasource ds) {
        stop(ds.getId());
        JsonNode cfg = configParser.parse(ds);
        int interval = DatasourceConfigParser.integer(cfg, "intervalSec", defaultIntervalSec());
        interval = Math.max(5, interval);
        // 抖动：避免大批数据源在同一秒同时发起采集（惊群 / 连接风暴）
        int jitter = ThreadLocalRandom.current().nextInt(0, Math.min(5, interval) + 1);
        ScheduledFuture<?> f = scheduler.scheduleWithFixedDelay(
                () -> dispatch(ds, cfg), jitter, interval, TimeUnit.SECONDS);
        tasks.put(ds.getId(), f);
        log.info("{} 采集任务已启动: {} interval={}s jitter={}s", protocolName(), ds.getSourceName(), interval, jitter);
    }

    /** 调度线程只做准入与派发，poll 在虚拟线程中执行，避免阻塞后续数据源的调度 */
    private void dispatch(CollectDatasource ds, JsonNode cfg) {
        if (!permits.tryAcquire()) {
            log.debug("{} 数据源[{}]采集并发已达上限，跳过本轮", protocolName(), ds.getSourceName());
            return;
        }
        try {
            workers.submit(() -> {
                try {
                    runOnce(ds, cfg);
                } finally {
                    permits.release();
                }
            });
        } catch (RejectedExecutionException e) {
            permits.release();
            log.warn("{} 数据源[{}]采集任务提交失败: {}", protocolName(), ds.getSourceName(), e.getMessage());
        }
    }

    private void runOnce(CollectDatasource ds, JsonNode cfg) {
        long t0 = System.currentTimeMillis();
        try {
            poll(ds, cfg);
        } catch (Exception e) {
            statsService.markError(ds.getId(), protocolName() + ": " + e.getMessage());
            log.warn("{} 数据源[{}]采集失败: {}", protocolName(), ds.getSourceName(), e.getMessage());
        } finally {
            log.debug("{} 数据源[{}]采集完成，耗时 {}ms", protocolName(), ds.getSourceName(),
                    System.currentTimeMillis() - t0);
        }
    }

    @Override
    public void stop(Long datasourceId) {
        ScheduledFuture<?> f = tasks.remove(datasourceId);
        if (f != null) {
            f.cancel(true);
        }
    }

    @Override
    public boolean running(Long datasourceId) {
        ScheduledFuture<?> f = tasks.get(datasourceId);
        return f != null && !f.isCancelled() && !f.isDone();
    }

    @PreDestroy
    public void shutdown() {
        tasks.values().forEach(f -> f.cancel(true));
        tasks.clear();
        scheduler.shutdownNow();
        workers.shutdownNow();
    }
}
