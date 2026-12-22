package com.audit.collector.core;

import com.audit.concurrent.MetricsCollector;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** V4：接入通道按令牌/Agent 的固定窗口限流 */
class IngestRateLimiterTest {

    @Test
    void limitsPerKeyWithinWindowAndIsolatesKeys() {
        MetricsCollector metrics = new MetricsCollector();
        IngestRateLimiter limiter = new IngestRateLimiter(3, metrics);
        assertEquals(3, limiter.limit());
        assertTrue(limiter.tryAcquire("ingest:1"));
        assertTrue(limiter.tryAcquire("ingest:1"));
        assertTrue(limiter.tryAcquire("ingest:1"));
        assertFalse(limiter.tryAcquire("ingest:1"), "同一 key 第 4 次应被限流");
        // 其他 key 独立计数
        assertTrue(limiter.tryAcquire("ingest:2"));
        assertTrue(limiter.tryAcquire("agent:a1"));
        // 空白 key 归入匿名桶
        assertTrue(limiter.tryAcquire(null));
        assertTrue(limiter.tryAcquire(""));
        assertTrue(limiter.tryAcquire("  "));
        assertFalse(limiter.tryAcquire(null));
        // 拒绝计数进入 MetricsCollector（/api/metrics 暴露 audit_logs_ingest_rate_limited_total）
        assertEquals(2L, metrics.get(IngestRateLimiter.METRIC_RATE_LIMITED));
    }

    @Test
    void zeroDisablesRateLimit() {
        MetricsCollector metrics = new MetricsCollector();
        IngestRateLimiter limiter = new IngestRateLimiter(0, metrics);
        for (int i = 0; i < 1000; i++) {
            assertTrue(limiter.tryAcquire("k"));
        }
        assertEquals(0, limiter.limit());
        assertEquals(0L, metrics.get(IngestRateLimiter.METRIC_RATE_LIMITED));
    }
}
