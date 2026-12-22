package com.audit.collector.core;

import com.audit.concurrent.MetricsCollector;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 接入通道按令牌/Agent 维度的固定窗口限流（审查项 V4）。
 *
 * <p>适用于 {@code POST /ingest/http}（key=ingest:数据源ID）与 {@code POST /agent/logs}
 * （key=agent:AgentID）。单请求体积/条数上限只能防单包放大，无法阻止合法令牌下的高频重试/泄露放大，
 * 这里补上每分钟请求数配额。配置 {@code audit.ingest.rate-limit-per-minute}（默认 60，0 关闭）。</p>
 *
 * <p>进程内计数（单实例/单 web 进程即可满足等保场景）；键数过多时周期性剔除过期窗口，避免内存增长。
 * 每次拒绝计入 {@link MetricsCollector} 的 {@code ingest.rate_limited}，由 {@code /api/metrics}
 * 暴露为 {@code audit_logs_ingest_rate_limited_total}。</p>
 */
@Component
public class IngestRateLimiter {

    private static final long WINDOW_MS = 60_000L;
    /** 每累计多少次请求触发一次过期窗口清理 */
    private static final int CLEAN_EVERY = 4096;
    public static final String METRIC_RATE_LIMITED = "ingest.rate_limited";

    private final int maxPerMinute;
    private final MetricsCollector metrics;
    private final ConcurrentHashMap<String, Window> windows = new ConcurrentHashMap<>();
    private final AtomicInteger ops = new AtomicInteger();

    public IngestRateLimiter(@Value("${audit.ingest.rate-limit-per-minute:60}") int maxPerMinute,
                             MetricsCollector metrics) {
        this.maxPerMinute = Math.max(0, maxPerMinute);
        this.metrics = metrics;
    }

    /** 当前配额（次/分钟）；<=0 表示未开启限流 */
    public int limit() {
        return maxPerMinute;
    }

    /**
     * 尝试获取一次配额。
     *
     * @param key 限流维度（令牌/数据源/Agent），为空时归入匿名桶
     * @return true 允许；false 超限（调用方应返回 429）
     */
    public boolean tryAcquire(String key) {
        if (maxPerMinute <= 0) {
            return true;
        }
        long now = System.currentTimeMillis();
        Window w = windows.computeIfAbsent(key == null || key.isBlank() ? "-" : key,
                k -> new Window(now + WINDOW_MS));
        synchronized (w) {
            if (now >= w.resetAt) {
                w.resetAt = now + WINDOW_MS;
                w.count = 0;
            }
            if (w.count >= maxPerMinute) {
                if (metrics != null) {
                    metrics.increment(METRIC_RATE_LIMITED);
                }
                return false;
            }
            w.count++;
        }
        if ((ops.incrementAndGet() & (CLEAN_EVERY - 1)) == 0) {
            windows.entrySet().removeIf(e -> e.getValue().resetAt < now);
        }
        return true;
    }

    private static final class Window {
        volatile long resetAt;
        int count;

        Window(long resetAt) {
            this.resetAt = resetAt;
        }
    }
}
