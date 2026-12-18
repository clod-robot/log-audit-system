package com.audit.concurrent;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;

/**
 * 【多线程优化】并行聚合编排器
 *
 * 使用 CompletableFuture 将大屏的多个统计维度（日志趋势/威胁分布/资产状态/告警）
 * 并行查询，总延迟 = max(子任务) 而非 sum(子任务)，大屏首屏加载提速 3~4 倍。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class ParallelAggregator {

    private final ThreadPoolManager poolManager;

    /** 并行执行多个聚合任务（不限定数据范围，系统内部调用） */
    public Map<String, Object> aggregate(Map<String, java.util.function.Supplier<Object>> tasks) {
        return aggregate(tasks, null);
    }

    /**
     * 并行执行多个聚合任务，并在每个执行线程内绑定数据范围快照。
     * <p>线程池线程不会继承请求线程的 ThreadLocal，若不显式绑定，
     * 范围过滤在聚合线程中会退化为“不过滤”（越权）。</p>
     */
    public Map<String, Object> aggregate(Map<String, java.util.function.Supplier<Object>> tasks,
                                         com.audit.security.DataScopeContext.Info scope) {
        long t0 = System.currentTimeMillis();
        // 聚合子任务可能并发写入：使用并发容器，去掉原来的 synchronized(result)
        Map<String, Object> result = new java.util.concurrent.ConcurrentHashMap<>();

        List<CompletableFuture<Void>> futures = new ArrayList<>();
        tasks.forEach((key, supplier) -> {
            CompletableFuture<Void> f = CompletableFuture
                    .supplyAsync(() -> {
                        if (scope != null) {
                            com.audit.security.DataScopeContext.set(scope);
                        }
                        try {
                            return supplier.get();
                        } finally {
                            // 线程复用防护：任务结束必须清理，避免范围串到后续请求
                            com.audit.security.DataScopeContext.clear();
                        }
                    }, poolManager.getAggregatePool())
                    .exceptionally(ex -> {
                        log.warn("聚合任务[{}]失败: {}", key, ex.getMessage());
                        // 不能把 null 放进结果：SSE 推送后前端读取 overview.totalLogs 等字段会抛 JS 异常
                        return new java.util.LinkedHashMap<String, Object>();
                    })
                    .thenAccept(v -> result.put(key, v));
            futures.add(f);
        });

        CompletableFuture.allOf(futures.toArray(new CompletableFuture[0])).join();
        log.debug("并行聚合 {} 个维度完成, 耗时 {}ms", tasks.size(), System.currentTimeMillis() - t0);
        return result;
    }
}
