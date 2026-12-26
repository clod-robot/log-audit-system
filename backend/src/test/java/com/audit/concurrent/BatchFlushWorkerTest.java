package com.audit.concurrent;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * REL-01：BatchFlushWorker 持久化失败 spool / 停机排空 / 启动恢复 / 容量淘汰 测试
 */
class BatchFlushWorkerTest {

    @TempDir
    Path tempDir;

    private static Map<String, Object> record(int i) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", i);
        m.put("message", "log-" + i);
        return m;
    }

    private static long spoolFileCount(Path dir) throws Exception {
        if (!Files.isDirectory(dir)) {
            return 0;
        }
        try (Stream<Path> s = Files.list(dir)) {
            return s.filter(Files::isRegularFile)
                    .filter(p -> p.getFileName().toString().startsWith("spool-")
                            && p.getFileName().toString().endsWith(".log"))
                    .count();
        }
    }

    private BatchFlushWorker worker(RingBuffer<Map<String, Object>> rb,
                                    BatchFlushWorker.BatchPersister persister,
                                    LogSpool spool) {
        return new BatchFlushWorker(rb, mock(ThreadPoolManager.class), persister, spool);
    }

    private LogSpool spool(Path dir) {
        return new LogSpool(dir, 64L * 1024 * 1024, 512L * 1024 * 1024);
    }

    @Test
    void persistenceFailureWritesToSpoolAndLostIsZero() throws Exception {
        RingBuffer<Map<String, Object>> rb = new RingBuffer<>(1024);
        Path dir = tempDir.resolve("spool");
        LogSpool spool = spool(dir);
        BatchFlushWorker.BatchPersister persister = mock(BatchFlushWorker.BatchPersister.class);
        when(persister.persist(anyList())).thenThrow(new RuntimeException("db down"));
        BatchFlushWorker w = worker(rb, persister, spool);

        for (int i = 0; i < 3; i++) {
            rb.publish(record(i));
        }
        boolean ok = w.flush();

        assertFalse(ok, "持久化失败应返回 false");
        assertEquals(0, rb.pending(), "失败记录不应回灌内存缓冲");
        assertEquals(3, spool.getSpooledRecords());
        assertEquals(3, spool.getPendingRecords());
        assertEquals(0, spool.getLostRecords());
        assertEquals(0, w.getLostCount());
        assertEquals(1, spoolFileCount(dir));
        // 文件中确实有 3 行 JSON
        long lines;
        try (Stream<String> ls = Files.lines(dir.resolve("spool-000000000001.log"))) {
            lines = ls.filter(l -> !l.isBlank()).count();
        }
        assertEquals(3, lines);
    }

    @Test
    void stopDrainsRingBufferToPersisterWhenDbHealthy() {
        RingBuffer<Map<String, Object>> rb = new RingBuffer<>(1024);
        Path dir = tempDir.resolve("spool-ok");
        LogSpool spool = spool(dir);
        List<Map<String, Object>> persisted = new ArrayList<>();
        BatchFlushWorker.BatchPersister persister = mock(BatchFlushWorker.BatchPersister.class);
        when(persister.persist(anyList())).thenAnswer(inv -> {
            List<Map<String, Object>> batch = inv.getArgument(0);
            synchronized (persisted) {
                persisted.addAll(batch);
            }
            return List.of();
        });
        BatchFlushWorker w = worker(rb, persister, spool);

        for (int i = 0; i < 5; i++) {
            rb.publish(record(i));
        }
        w.stop();

        assertEquals(0, rb.pending());
        assertEquals(5, persisted.size());
        assertEquals(0, spool.getSpooledRecords());
        assertEquals(0, spool.getPendingRecords());
        assertEquals(0, spool.getLostRecords());
    }

    @Test
    void stopWritesRemainingToSpoolWhenDbThrows() throws Exception {
        RingBuffer<Map<String, Object>> rb = new RingBuffer<>(1024);
        Path dir = tempDir.resolve("spool-down");
        LogSpool spool = spool(dir);
        BatchFlushWorker.BatchPersister persister = mock(BatchFlushWorker.BatchPersister.class);
        when(persister.persist(anyList())).thenThrow(new RuntimeException("db down"));
        BatchFlushWorker w = worker(rb, persister, spool);

        for (int i = 0; i < 5; i++) {
            rb.publish(record(i));
        }
        w.stop();

        assertEquals(0, rb.pending(), "停机后 RingBuffer 应已排空");
        assertEquals(5, spool.getSpooledRecords());
        assertEquals(5, spool.getPendingRecords());
        assertEquals(0, spool.getLostRecords());
        assertEquals(1, spoolFileCount(dir));
    }

    @Test
    void stopTimesOutAndSpoolsRemainingRecords() throws Exception {
        RingBuffer<Map<String, Object>> rb = new RingBuffer<>(1024);
        Path dir = tempDir.resolve("spool-timeout");
        LogSpool spool = spool(dir);
        BatchFlushWorker.BatchPersister persister = mock(BatchFlushWorker.BatchPersister.class);
        when(persister.persist(anyList())).thenAnswer(inv -> {
            try {
                Thread.sleep(5000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new RuntimeException("interrupted", e);
            }
            return List.of();
        });
        BatchFlushWorker w = worker(rb, persister, spool);
        w.setStopTimeoutMs(200);

        for (int i = 0; i < 3; i++) {
            rb.publish(record(i));
        }
        long t0 = System.currentTimeMillis();
        w.stop();
        long elapsed = System.currentTimeMillis() - t0;

        assertTrue(elapsed < 3000, "停机应受超时上限约束, 实际 " + elapsed + "ms");
        assertEquals(0, rb.pending());
        assertEquals(3, spool.getSpooledRecords());
        assertEquals(3, spool.getPendingRecords());
        assertEquals(0, spool.getLostRecords());
    }

    @Test
    void recoveryReplaysSpoolAndCleansFiles() throws Exception {
        RingBuffer<Map<String, Object>> rb1 = new RingBuffer<>(1024);
        Path dir = tempDir.resolve("spool-recover");
        LogSpool spool1 = spool(dir);
        BatchFlushWorker.BatchPersister failing = mock(BatchFlushWorker.BatchPersister.class);
        when(failing.persist(anyList())).thenThrow(new RuntimeException("db down"));
        BatchFlushWorker w1 = worker(rb1, failing, spool1);
        for (int i = 0; i < 4; i++) {
            rb1.publish(record(i));
        }
        w1.flush();
        assertEquals(4, spool1.getPendingRecords());
        assertEquals(1, spoolFileCount(dir));

        // 启动恢复：DB 正常，回放成功并删除文件
        RingBuffer<Map<String, Object>> rb2 = new RingBuffer<>(1024);
        LogSpool spool2 = spool(dir);
        List<Map<String, Object>> replayed = new ArrayList<>();
        BatchFlushWorker.BatchPersister healthy = mock(BatchFlushWorker.BatchPersister.class);
        when(healthy.persist(anyList())).thenAnswer(inv -> {
            List<Map<String, Object>> batch = inv.getArgument(0);
            synchronized (replayed) {
                replayed.addAll(batch);
            }
            return List.of();
        });
        BatchFlushWorker w2 = worker(rb2, healthy, spool2);
        int recovered = w2.recoverSpool();

        assertEquals(4, recovered);
        assertEquals(4, replayed.size());
        assertEquals(4, w2.getRecoveredCount());
        assertEquals(0, spool2.getPendingRecords());
        assertFalse(spool2.hasPendingFiles());
        assertEquals(0, spoolFileCount(dir));
    }

    @Test
    void recoveryFailureKeepsSpoolFileForRetry() throws Exception {
        RingBuffer<Map<String, Object>> rb = new RingBuffer<>(1024);
        Path dir = tempDir.resolve("spool-retry");
        LogSpool spool = spool(dir);
        BatchFlushWorker.BatchPersister failing = mock(BatchFlushWorker.BatchPersister.class);
        when(failing.persist(anyList())).thenThrow(new RuntimeException("db down"));
        BatchFlushWorker w = worker(rb, failing, spool);
        for (int i = 0; i < 3; i++) {
            rb.publish(record(i));
        }
        w.flush();
        assertEquals(3, spool.getPendingRecords());

        // 回放失败：文件保留、记录仍待回放
        int recovered = w.recoverSpool();
        assertEquals(0, recovered);
        assertTrue(spool.hasPendingFiles());
        assertEquals(1, spoolFileCount(dir));
        assertEquals(3, spool.getPendingRecords());

        // 再次恢复（DB 恢复）成功
        List<Map<String, Object>> replayed = new ArrayList<>();
        BatchFlushWorker.BatchPersister healthy = mock(BatchFlushWorker.BatchPersister.class);
        when(healthy.persist(anyList())).thenAnswer(inv -> {
            List<Map<String, Object>> batch = inv.getArgument(0);
            synchronized (replayed) {
                replayed.addAll(batch);
            }
            return List.of();
        });
        LogSpool spool2 = spool(dir);
        BatchFlushWorker w2 = worker(new RingBuffer<>(1024), healthy, spool2);
        int recovered2 = w2.recoverSpool();
        assertEquals(3, recovered2);
        assertEquals(3, replayed.size());
        assertFalse(spool2.hasPendingFiles());
        assertEquals(0, spool2.getPendingRecords());
    }

    @Test
    void partialReplayFailureKeepsUnprocessedRecords() throws Exception {
        RingBuffer<Map<String, Object>> rb = new RingBuffer<>(1024);
        Path dir = tempDir.resolve("spool-partial");
        LogSpool spool = spool(dir);
        BatchFlushWorker.BatchPersister failing = mock(BatchFlushWorker.BatchPersister.class);
        when(failing.persist(anyList())).thenThrow(new RuntimeException("db down"));
        BatchFlushWorker w = worker(rb, failing, spool);
        for (int i = 0; i < 5; i++) {
            rb.publish(record(i));
        }
        w.flush();
        assertEquals(5, spool.getPendingRecords());

        // 第一批（2 条）成功，第二批失败
        AtomicInteger calls = new AtomicInteger();
        BatchFlushWorker.BatchPersister flaky = mock(BatchFlushWorker.BatchPersister.class);
        when(flaky.persist(anyList())).thenAnswer(inv -> {
            if (calls.getAndIncrement() == 0) {
                return List.of();
            }
            throw new RuntimeException("db flapping");
        });
        LogSpool spool2 = spool(dir);
        int recovered = spool2.replay(flaky, 2);
        assertEquals(2, recovered);
        assertTrue(spool2.hasPendingFiles());
        assertEquals(3, spool2.getPendingRecords());
        assertEquals(1, spoolFileCount(dir));
    }

    @Test
    void capacityLimitEvictsOldestAndCountsLost() throws Exception {
        RingBuffer<Map<String, Object>> rb = new RingBuffer<>(1024);
        Path dir = tempDir.resolve("spool-evict");
        // 每条记录 JSON 约 100+ 字节；单文件上限 130 字节 -> 每条一个文件；总上限 250 -> 最多保留 2 个文件
        LogSpool spool = new LogSpool(dir, 130, 250);
        BatchFlushWorker.BatchPersister failing = mock(BatchFlushWorker.BatchPersister.class);
        when(failing.persist(anyList())).thenThrow(new RuntimeException("db down"));
        BatchFlushWorker w = worker(rb, failing, spool);

        for (int i = 0; i < 3; i++) {
            Map<String, Object> r = new LinkedHashMap<>();
            r.put("id", i);
            r.put("payload", "x".repeat(80));
            rb.publish(r);
            w.flush();
        }

        assertEquals(3, spool.getSpooledRecords());
        assertEquals(1, spool.getLostRecords(), "超容量应淘汰最旧文件并计入丢失");
        assertEquals(2, spool.getPendingRecords());
        assertEquals(2, spoolFileCount(dir));
        // 最旧文件已被删除，剩余为后写入的两个文件
        assertFalse(Files.exists(dir.resolve("spool-000000000001.log")));
        assertTrue(Files.exists(dir.resolve("spool-000000000002.log")));
        assertTrue(Files.exists(dir.resolve("spool-000000000003.log")));
    }

    @Test
    void flushSuccessDoesNotTouchSpool() throws Exception {
        RingBuffer<Map<String, Object>> rb = new RingBuffer<>(1024);
        Path dir = tempDir.resolve("spool-unused");
        LogSpool spool = spool(dir);
        BatchFlushWorker.BatchPersister persister = mock(BatchFlushWorker.BatchPersister.class);
        when(persister.persist(anyList())).thenReturn(List.of());
        BatchFlushWorker w = worker(rb, persister, spool);

        rb.publish(record(1));
        rb.publish(record(2));
        assertTrue(w.flush());

        assertEquals(0, rb.pending());
        assertEquals(0, spool.getSpooledRecords());
        assertEquals(0, spool.getPendingRecords());
        assertEquals(0, spool.getLostRecords());
        assertFalse(Files.exists(dir));
    }
}
