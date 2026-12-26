package com.audit.concurrent;

import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/** PERF-02 有界虚拟线程池并发上限/队列/拒绝计数；PERF-03 独立 tiMatchPool 与关闭覆盖。 */
class ThreadPoolManagerTest {

    @Test
    void tiMatchPoolIsIndependentAndShutdownCoversAllPools() throws Exception {
        ThreadPoolManager m = new ThreadPoolManager();
        m.init();
        try {
            assertNotNull(m.getTiMatchPool());
            assertNotSame(m.getAlertPool(), m.getTiMatchPool(), "情报匹配池必须独立于告警评估池");
            Future<?> f = m.getTiMatchPool().submit(() -> { });
            f.get(2, TimeUnit.SECONDS);
        } finally {
            m.shutdown();
        }
        assertTrue(m.getAlertPool().isShutdown());
        assertTrue(m.getTiMatchPool().isShutdown(), "shutdown 必须覆盖新池 tiMatchPool");
        assertTrue(m.getWritePool().isShutdown());
        assertTrue(m.getSsePool().isShutdown());
        assertTrue(m.getAggregatePool().isShutdown());
        assertTrue(m.getNotifyPool().isShutdown());
    }

    @Test
    @SuppressWarnings("unchecked")
    void boundedVirtualPoolLimitsConcurrencyAndRejectsWhenQueueFull() throws Exception {
        ThreadPoolManager m = new ThreadPoolManager();
        m.writeMaxConcurrency = 2;
        m.writeQueueCapacity = 2;
        m.init();
        CountDownLatch started = new CountDownLatch(2);
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger active = new AtomicInteger();
        AtomicInteger maxActive = new AtomicInteger();
        try {
            ExecutorService pool = m.getWritePool();
            for (int i = 0; i < 2; i++) {
                pool.submit(() -> {
                    int cur = active.incrementAndGet();
                    maxActive.accumulateAndGet(cur, Math::max);
                    started.countDown();
                    try {
                        release.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    } finally {
                        active.decrementAndGet();
                    }
                });
            }
            assertTrue(started.await(3, TimeUnit.SECONDS), "两个并发任务应启动");
            Future<?> q1 = pool.submit(() -> { });
            Future<?> q2 = pool.submit(() -> { });
            assertThrows(RejectedExecutionException.class, () -> pool.submit(() -> { }),
                    "并发已满且队列已满时必须快速拒绝，不能无界堆积");

            assertEquals(1L, m.rejectedCount("write"));
            Map<String, Object> info = (Map<String, Object>) m.metrics().get("writePool");
            assertNotNull(info);
            assertEquals(2, ((Number) info.get("active")).intValue());
            assertEquals(2, ((Number) info.get("queue")).intValue());
            assertEquals(1L, ((Number) info.get("rejected")).longValue());
            assertEquals("virtual-thread", m.metrics().get("write"), "兼容旧前端字段");

            release.countDown();
            q1.get(3, TimeUnit.SECONDS);
            q2.get(3, TimeUnit.SECONDS);
            assertTrue(maxActive.get() <= 2, "并发数不得超过上限 2，实际 " + maxActive.get());
        } finally {
            release.countDown();
            m.shutdown();
        }
    }
}
