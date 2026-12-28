package com.audit.analyze;

import com.audit.concurrent.MetricsCollector;
import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** OPT-C4：检测查询短 TTL 缓存 */
class DetectionQueryCacheTest {

    @Test
    void hitMissAndSameValueWithinTtl() {
        DetectionQueryCache cache = new DetectionQueryCache();
        AtomicInteger loads = new AtomicInteger();
        assertEquals("v1", cache.get(DetectionQueryCache.Kind.BASELINE, "k", () -> {
            loads.incrementAndGet();
            return "v1";
        }));
        assertEquals("v1", cache.get(DetectionQueryCache.Kind.BASELINE, "k", () -> {
            loads.incrementAndGet();
            return "v2";
        }));
        assertEquals(1, loads.get(), "TTL 内同 key 只回源一次");
        assertEquals(1, cache.hits());
        assertEquals(1, cache.misses());
    }

    @Test
    void cachesNullResultToAvoidRepeatedEmptyLookups() {
        DetectionQueryCache cache = new DetectionQueryCache();
        AtomicInteger loads = new AtomicInteger();
        for (int i = 0; i < 3; i++) {
            assertNull(cache.get(DetectionQueryCache.Kind.UEBA_STATE, "absent", () -> {
                loads.incrementAndGet();
                return null;
            }));
        }
        assertEquals(1, loads.get(), "冷启动空结果也应在 TTL 内缓存");
    }

    @Test
    void expiredEntryReloads() throws InterruptedException {
        DetectionQueryCache cache = new DetectionQueryCache();
        cache.setCountTtlSeconds(1);
        AtomicInteger loads = new AtomicInteger();
        cache.get(DetectionQueryCache.Kind.COUNT, "c", () -> loads.incrementAndGet());
        Thread.sleep(1100);
        cache.get(DetectionQueryCache.Kind.COUNT, "c", () -> loads.incrementAndGet());
        assertEquals(2, loads.get(), "过期后应重新回源");
    }

    @Test
    void invalidateForcesReload() {
        DetectionQueryCache cache = new DetectionQueryCache();
        AtomicInteger loads = new AtomicInteger();
        cache.get(DetectionQueryCache.Kind.BASELINE, "b", () -> loads.incrementAndGet());
        cache.invalidate(DetectionQueryCache.Kind.BASELINE, "b");
        cache.get(DetectionQueryCache.Kind.BASELINE, "b", () -> loads.incrementAndGet());
        assertEquals(2, loads.get());
    }

    @Test
    void disabledBypassesCache() {
        DetectionQueryCache cache = new DetectionQueryCache();
        cache.setEnabled(false);
        AtomicInteger loads = new AtomicInteger();
        cache.get(DetectionQueryCache.Kind.BASELINE, "k", () -> loads.incrementAndGet());
        cache.get(DetectionQueryCache.Kind.BASELINE, "k", () -> loads.incrementAndGet());
        assertEquals(2, loads.get());
        assertEquals(2, cache.bypassCount());
        assertEquals(0, cache.size());
    }

    @Test
    void boundedByMaxEntriesWithoutEvictingValidOnes() {
        DetectionQueryCache cache = new DetectionQueryCache();
        cache.setMaxEntries(2);
        cache.setCountTtlSeconds(600);
        AtomicInteger loads = new AtomicInteger();
        cache.get(DetectionQueryCache.Kind.COUNT, "a", () -> loads.incrementAndGet());
        cache.get(DetectionQueryCache.Kind.COUNT, "b", () -> loads.incrementAndGet());
        cache.get(DetectionQueryCache.Kind.COUNT, "c", () -> loads.incrementAndGet());
        assertTrue(cache.size() <= 2);
        int before = loads.get();
        cache.get(DetectionQueryCache.Kind.COUNT, "c", () -> loads.incrementAndGet());
        assertEquals(before + 1, loads.get(), "超上限的 key 不缓存，回源查询");
    }

    @Test
    void metricsCountersExposed() {
        MetricsCollector m = new MetricsCollector();
        DetectionQueryCache cache = new DetectionQueryCache();
        cache.setMetrics(m);
        cache.get(DetectionQueryCache.Kind.BASELINE, "k", () -> "v");
        cache.get(DetectionQueryCache.Kind.BASELINE, "k", () -> "v");
        assertEquals(1L, m.get("detect.cache.miss"));
        assertEquals(1L, m.get("detect.cache.hit"));
    }
}
