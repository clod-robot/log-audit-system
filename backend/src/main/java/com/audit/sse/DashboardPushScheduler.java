package com.audit.sse;

import com.audit.concurrent.MetricsCollector;
import com.audit.concurrent.ParallelAggregator;
import com.audit.concurrent.ThreadPoolManager;
import com.audit.service.DashboardService;
import com.audit.service.SystemMetricsService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Supplier;

/**
 * SSE 定时推送调度器
 *
 * 每 3 秒并行聚合大屏数据（并行度优化），通过 SSE 主动推送到前端，
 * 前端无需轮询。仅在有客户端连接时才聚合，节省计算资源。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class DashboardPushScheduler {

    private final SseEmitterManager emitterManager;
    private final DashboardService dashboardService;
    private final ParallelAggregator aggregator;
    private final MetricsCollector metrics;
    private final ThreadPoolManager poolManager;
    /** 系统资源快照服务：CPU/内存/磁盘 10s 采集一次缓存，推送时读缓存避免高频采集开销 */
    private final SystemMetricsService systemMetrics;

    @Scheduled(fixedDelay = 3000)
    public void push() {
        if (!com.audit.utils.RoleGuard.isWeb()) return; // 定时任务仅 web 主进程执行
        if (emitterManager.clientCount() == 0) return; // 无客户端，跳过聚合

        // 修复 P0-4：大屏数据必须按接收者的数据范围计算，不能把全量态势广播给所有连接。
        // 按 scope 分组，同一分组只聚合一次（ALL/同部门/同节点/同用户分别复用）。
        Map<String, com.audit.security.DataScopeContext.Info> groups = emitterManager.scopes();
        if (groups.isEmpty()) return;
        long timestamp = System.currentTimeMillis();
        for (Map.Entry<String, com.audit.security.DataScopeContext.Info> group : groups.entrySet()) {
            Map<String, Supplier<Object>> tasks = new LinkedHashMap<>();
            tasks.put("overview", dashboardService::overview);
            tasks.put("trend", () -> dashboardService.logTrend(24));
            tasks.put("distribution", dashboardService::attackDistribution);
            tasks.put("attackTypes", dashboardService::alertTypeDistribution);
            tasks.put("geo", dashboardService::geoDistribution);
            tasks.put("runtime", () -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("metrics", metrics.snapshot());
                Map<String, Object> pools = new LinkedHashMap<>(poolManager.metrics());
                pools.put("sseClients", emitterManager.clientCount());
                m.put("pools", pools);
                // 服务器系统资源（CPU/内存/磁盘分区），读缓存快照
                m.put("system", systemMetrics.snapshot());
                return m;
            });
            Map<String, Object> data = aggregator.aggregate(tasks, group.getValue());
            data.put("timestamp", timestamp);
            emitterManager.notifyGroup(group.getKey(), data);
        }
    }
}
