package com.audit.collector.netflow;

import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

/** 模板缓存：TTL 过期清理、全局/单 exporter 容量上限与 LRU 淘汰。 */
class NetflowTemplateRegistryTest {

    private static final Map<Integer, Integer> FIELDS = Map.of(8, 4, 12, 4);

    @Test
    void expiredTemplateIsNotReturnedAndIsCleanedUp() {
        AtomicLong clock = new AtomicLong(0);
        NetflowTemplateRegistry registry = new NetflowTemplateRegistry(1000, 100, 100, clock::get);
        registry.put(1, 256, FIELDS);
        assertNotNull(registry.get(1, 256));
        assertEquals(1, registry.size());

        clock.set(1_000_000_000L); // 1 秒后过期
        assertNull(registry.get(1, 256), "过期模板不应再命中");
        assertEquals(0, registry.size(), "get 命中过期项时应惰性清理");

        registry.put(2, 257, FIELDS);
        clock.addAndGet(1_000_000_000L);
        assertEquals(1, registry.cleanupExpired());
        assertEquals(0, registry.size());
    }

    @Test
    void evictsLeastRecentlyUsedWhenGlobalCapacityExceeded() {
        AtomicLong clock = new AtomicLong(0);
        NetflowTemplateRegistry registry = new NetflowTemplateRegistry(60_000, 2, 100, clock::get);
        registry.put(1, 100, FIELDS);
        clock.addAndGet(1_000_000L);
        registry.put(2, 100, FIELDS);
        clock.addAndGet(1_000_000L);
        assertNotNull(registry.get(1, 100), "访问刷新 LRU");
        clock.addAndGet(1_000_000L);
        registry.put(3, 100, FIELDS);

        assertEquals(2, registry.size(), "超过容量应淘汰最久未访问项");
        assertNotNull(registry.get(1, 100), "最近被访问的模板应保留");
        assertNull(registry.get(2, 100), "最久未访问的模板应被淘汰");
        assertNotNull(registry.get(3, 100));
    }

    @Test
    void evictsOldestTemplatePerExporter() {
        AtomicLong clock = new AtomicLong(0);
        NetflowTemplateRegistry registry = new NetflowTemplateRegistry(60_000, 100, 2, clock::get);
        registry.put(7, 1, FIELDS);
        clock.addAndGet(1_000_000L);
        registry.put(7, 2, FIELDS);
        clock.addAndGet(1_000_000L);
        registry.put(7, 3, FIELDS);

        assertEquals(2, registry.size());
        assertNull(registry.get(7, 1), "单 exporter 超限应淘汰最旧模板");
        assertNotNull(registry.get(7, 2));
        assertNotNull(registry.get(7, 3));
    }

    @Test
    void templateFloodDoesNotExceedCapacityOrThrow() {
        AtomicLong clock = new AtomicLong(0);
        NetflowTemplateRegistry registry = new NetflowTemplateRegistry(60_000, 100, 10, clock::get);
        for (int i = 0; i < 5000; i++) {
            clock.addAndGet(1000L);
            final int source = i % 50;
            final int templateId = i;
            assertDoesNotThrow(() -> registry.put(source, templateId, FIELDS));
        }
        assertTrue(registry.size() <= 100, "模板总数不得超过全局容量上限");
        assertDoesNotThrow(() -> registry.put(999, 1, FIELDS));
        assertTrue(registry.size() <= 100);
    }
}
