package com.audit.service.impl;

import com.audit.analyze.behavior.BehaviorBaselineService;
import com.audit.concurrent.MetricsCollector;
import com.audit.concurrent.ThreadPoolManager;
import com.audit.entity.AuditLog;
import com.audit.mapper.AuditLogMapper;
import com.audit.metrics.PrometheusMetricsController;
import com.audit.metrics.SearchMetrics;
import com.audit.normalizer.aggregate.LogAggregator;
import com.audit.search.EsLogIndexWriter;
import com.audit.search.LogIndexWriter;
import com.audit.search.LogSearchEngine;
import com.audit.security.DataScopeHelper;
import com.audit.ueba.UebaModelService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.*;

/**
 * OPT-K1/K2/K4：Kafka→MySQL 消费落库链路优化回归测试。
 *
 * <p>不依赖真实 MySQL / Kafka / Redis：mapper、service、poolManager 全部 mock，
 * 仅验证并行转换等价性、批内聚合语义、检测批量合并与新增指标。</p>
 */
class LogServiceImplConsumeTest {

    private final ExecutorService enrichExecutor = new ThreadPoolExecutor(
            4, 4, 0L, TimeUnit.MILLISECONDS, new LinkedBlockingQueue<>(256),
            new ThreadPoolExecutor.CallerRunsPolicy());
    private final ExecutorService detectExecutor = new ThreadPoolExecutor(
            2, 2, 0L, TimeUnit.MILLISECONDS, new LinkedBlockingQueue<>(64),
            new ThreadPoolExecutor.AbortPolicy());

    private static Map<String, Object> record(String eventId, String user, int repeat, long logTimeMillis) {
        Map<String, Object> r = new LinkedHashMap<>();
        // 带 parseStatus 使 enrichIfUnparsed 直接短路，避免测试中触发真实解析责任链/聚合器
        r.put("parseStatus", "PARSED");
        r.put("parserName", "test");
        r.put("eventId", eventId);
        r.put("logType", "syslog");
        r.put("sourceIp", "192.168.100.21");
        r.put("destIp", "10.0.0.1");
        r.put("userName", user);
        r.put("hostName", "bench-host");
        r.put("message", "eps_bench_20261228 seq=%s user=%s" .formatted(eventId, user));
        r.put("rawMessage", "eps_bench_20261228 seq=%s user=%s" .formatted(eventId, user));
        r.put("logTime", logTimeMillis);
        r.put("repeatCount", repeat);
        return r;
    }

    private static List<Map<String, Object>> records(int n) {
        List<Map<String, Object>> out = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            out.add(record("EVT-" + i, "user-" + (i % 7), 1, 1766900000000L + i * 1000L));
        }
        return out;
    }

    /** 构造受测对象：@RequiredArgsConstructor 生成的 9 参构造器 + 字段值注入 */
    private LogServiceImpl service(ThreadPoolManager poolManager, MetricsCollector metrics,
                                   AuditLogMapper mapper, BehaviorBaselineService baseline,
                                   UebaModelService ueba, LogIndexWriter indexWriter) {
        LogServiceImpl s = new LogServiceImpl(
                mapper,
                mock(DataScopeHelper.class),
                baseline,
                ueba,
                mock(LogAggregator.class),
                mock(LogSearchEngine.class),
                indexWriter,
                poolManager,
                metrics);
        ReflectionTestUtils.setField(s, "batchSize", 1000);
        ReflectionTestUtils.setField(s, "consumeEnrichEnabled", true);
        ReflectionTestUtils.setField(s, "consumeEnrichChunkSize", 16);
        ReflectionTestUtils.setField(s, "consumeDetectEnabled", true);
        ReflectionTestUtils.setField(s, "consumeDetectBatchSize", 8);
        ReflectionTestUtils.setField(s, "consumeDetectDedupeEnabled", true);
        return s;
    }

    private ThreadPoolManager poolManager() {
        ThreadPoolManager pm = mock(ThreadPoolManager.class);
        when(pm.getConsumeEnrichPool()).thenReturn(enrichExecutor);
        when(pm.getConsumeDetectPool()).thenReturn(detectExecutor);
        return pm;
    }

    @AfterEach
    void tearDown() {
        enrichExecutor.shutdownNow();
        detectExecutor.shutdownNow();
    }

    /** OPT-K1：串行与并行产出逐字段相等且顺序一致 */
    @Test
    @SuppressWarnings("unchecked")
    void parallelConvertEquivalentToSerialAndKeepsOrder() {
        List<Map<String, Object>> input = records(80);
        ThreadPoolManager pm = poolManager();
        MetricsCollector metrics = new MetricsCollector();
        LogServiceImpl parallel = service(pm, metrics, mock(AuditLogMapper.class),
                mock(BehaviorBaselineService.class), mock(UebaModelService.class), mock(LogIndexWriter.class));

        List<AuditLog> got = (List<AuditLog>) ReflectionTestUtils.invokeMethod(parallel, "convertRecords", input);
        assertNotNull(got);
        assertEquals(input.size(), got.size());

        LogServiceImpl serial = service(pm, metrics, mock(AuditLogMapper.class),
                mock(BehaviorBaselineService.class), mock(UebaModelService.class), mock(LogIndexWriter.class));
        ReflectionTestUtils.setField(serial, "consumeEnrichEnabled", false);
        List<AuditLog> expected = (List<AuditLog>) ReflectionTestUtils.invokeMethod(serial, "convertRecords", input);

        assertEquals(expected.size(), got.size());
        for (int i = 0; i < expected.size(); i++) {
            AuditLog a = expected.get(i);
            AuditLog b = got.get(i);
            assertFieldEquals(a, b, i);
        }
    }

    private static void assertFieldEquals(AuditLog a, AuditLog b, int i) {
        assertEquals(a.getEventId(), b.getEventId(), "eventId@" + i);
        assertEquals(a.getLogType(), b.getLogType(), "logType@" + i);
        assertEquals(a.getSourceIp(), b.getSourceIp(), "sourceIp@" + i);
        assertEquals(a.getDestIp(), b.getDestIp(), "destIp@" + i);
        assertEquals(a.getUserName(), b.getUserName(), "userName@" + i);
        assertEquals(a.getHostName(), b.getHostName(), "hostName@" + i);
        assertEquals(a.getRawMessage(), b.getRawMessage(), "rawMessage@" + i);
        assertEquals(a.getParseStatus(), b.getParseStatus(), "parseStatus@" + i);
        assertEquals(a.getParserName(), b.getParserName(), "parserName@" + i);
        assertEquals(a.getRepeatCount(), b.getRepeatCount(), "repeatCount@" + i);
        assertEquals(a.getAggregateDuplicate(), b.getAggregateDuplicate(), "aggregateDuplicate@" + i);
        assertEquals(a.getLogTime(), b.getLogTime(), "logTime@" + i);
        assertEquals(a.getLastTime(), b.getLastTime(), "lastTime@" + i);
        assertEquals(a.getNodeCode(), b.getNodeCode(), "nodeCode@" + i);
    }

    /** OPT-K1 回归：批内重复 eventId 的 repeatCount 累加、aggregateDuplicate 复位、lastTime 取最大 */
    @Test
    @SuppressWarnings("unchecked")
    void batchAggregationSemanticsUnchanged() {
        List<Map<String, Object>> input = new ArrayList<>();
        input.add(record("SAME", "u", 2, 1766900000000L));
        Map<String, Object> dup = record("SAME", "u", 3, 1766900005000L);
        dup.put("aggregateDuplicate", true);
        input.add(dup);
        input.add(record("OTHER", "v", 1, 1766900010000L));

        AuditLogMapper mapper = mock(AuditLogMapper.class);
        LogIndexWriter indexWriter = mock(LogIndexWriter.class);
        LogServiceImpl s = service(poolManager(), new MetricsCollector(), mapper,
                mock(BehaviorBaselineService.class), mock(UebaModelService.class), indexWriter);
        ReflectionTestUtils.setField(s, "consumeDetectEnabled", false);

        s.saveNormalizedLogBatch(input);

        ArgumentCaptor<List<AuditLog>> cap = ArgumentCaptor.forClass(List.class);
        verify(mapper, atLeastOnce()).insertBatch(cap.capture());
        List<AuditLog> all = new ArrayList<>();
        for (List<AuditLog> chunk : cap.getAllValues()) {
            all.addAll(chunk);
        }
        assertEquals(2, all.size(), "同 eventId 必须批内合并为 1 条");
        AuditLog same = all.stream().filter(e -> "SAME".equals(e.getEventId())).findFirst().orElseThrow();
        assertEquals(5, same.getRepeatCount(), "重复次数应累加 2+3");
        assertFalse(Boolean.TRUE.equals(same.getAggregateDuplicate()), "批内合并后必须复位走幂等插入");
        assertEquals(LocalDateTime.ofInstant(java.time.Instant.ofEpochMilli(1766900005000L),
                java.time.ZoneId.systemDefault()), same.getLastTime());
        verify(mapper, never()).insertBatchAggregated(anyList());
        verify(indexWriter, times(1)).writeBatch(anyList());
    }

    /** OPT-K2：检测按组合并提交、逐条不漏；落库异常时不提交检测 */
    @Test
    void detectionBatchedAndSkippedOnPersistFailure() {
        List<Map<String, Object>> input = records(20);
        AuditLogMapper mapper = mock(AuditLogMapper.class);
        BehaviorBaselineService baseline = mock(BehaviorBaselineService.class);
        UebaModelService ueba = mock(UebaModelService.class);
        ThreadPoolManager pm = poolManager();
        LogServiceImpl s = service(pm, new MetricsCollector(), mapper, baseline, ueba, mock(LogIndexWriter.class));

        s.saveNormalizedLogBatch(input);
        // 等待异步检测任务执行完毕
        detectExecutor.shutdown();
        try {
            assertTrue(detectExecutor.awaitTermination(10, TimeUnit.SECONDS));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            fail("检测任务未在预期时间内完成");
        }
        // OPT-C4：组大小 8 → 每组内按「用户|主机|来源IP|目的端口」去重（records 用户按 i%7 轮转，同组内 sourceIp 相同）
        int expectedDetect = 0;
        for (int from = 0; from < 20; from += 8) {
            expectedDetect += (int) java.util.stream.IntStream.range(from, Math.min(from + 8, 20))
                    .mapToObj(i -> "user-" + (i % 7)).distinct().count();
        }
        assertTrue(expectedDetect < 20, "同批同主体应被合并");
        verify(baseline, times(expectedDetect)).detectNow(any());
        verify(ueba, times(expectedDetect)).detect(any());
        // 独立检测池内同步执行，不再二次提交 alertPool
        verify(baseline, never()).detectAsync(any());
        verify(ueba, never()).detectAsync(any());
        verify(pm, never()).getAlertPool();
    }

    /** OPT-C4：去重开关关闭时回退为逐条检测（20 条 = 20 次） */
    @Test
    void detectionDedupeDisabledFallsBackToPerRecord() {
        List<Map<String, Object>> input = records(20);
        AuditLogMapper mapper = mock(AuditLogMapper.class);
        BehaviorBaselineService baseline = mock(BehaviorBaselineService.class);
        UebaModelService ueba = mock(UebaModelService.class);
        LogServiceImpl s = service(poolManager(), new MetricsCollector(), mapper, baseline, ueba,
                mock(LogIndexWriter.class));
        ReflectionTestUtils.setField(s, "consumeDetectDedupeEnabled", false);

        s.saveNormalizedLogBatch(input);
        detectExecutor.shutdown();
        try {
            assertTrue(detectExecutor.awaitTermination(10, TimeUnit.SECONDS));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            fail("检测任务未在预期时间内完成");
        }
        verify(baseline, times(20)).detectNow(any());
        verify(ueba, times(20)).detect(any());
    }

    @Test
    void detectionNotSubmittedWhenPersistFails() {
        List<Map<String, Object>> input = records(10);
        AuditLogMapper mapper = mock(AuditLogMapper.class);
        doThrow(new IllegalStateException("模拟落库失败")).when(mapper).insertBatch(anyList());
        BehaviorBaselineService baseline = mock(BehaviorBaselineService.class);
        UebaModelService ueba = mock(UebaModelService.class);
        LogServiceImpl s = service(poolManager(), new MetricsCollector(), mapper, baseline, ueba,
                mock(LogIndexWriter.class));

        assertThrows(IllegalStateException.class, () -> s.saveNormalizedLogBatch(input));
        verify(baseline, never()).detectAsync(any());
        verify(ueba, never()).detectAsync(any());
        verify(baseline, never()).detectNow(any());
        verify(ueba, never()).detect(any());
    }

    /** OPT-K3/K4：落库行数/耗时埋点 + 新 Prometheus 指标渲染 */
    @Test
    void newMetricsAreExposed() {
        MetricsCollector metrics = new MetricsCollector();
        metrics.add("logs.consume.records", 100);
        metrics.add("logs.consume.enriched", 100);
        metrics.add("logs.mysql.inserted", 90);
        metrics.add("logs.mysql.aggregated", 10);
        metrics.add("logs.consume.detect_dropped", 3);
        metrics.add("logs.mysql.persist_ms", 42);

        @SuppressWarnings("unchecked")
        ObjectProvider<EsLogIndexWriter> provider = mock(ObjectProvider.class);
        SearchMetrics searchMetrics = mock(SearchMetrics.class);
        when(searchMetrics.bucketBoundsMs()).thenReturn(new long[]{10L, 100L});
        when(searchMetrics.bucketCounts()).thenReturn(new long[3]);
        when(searchMetrics.count()).thenReturn(0L);
        when(searchMetrics.errors()).thenReturn(0L);
        when(searchMetrics.slow()).thenReturn(0L);
        when(searchMetrics.sumMs()).thenReturn(0L);
        PrometheusMetricsController controller = new PrometheusMetricsController(
                metrics, mock(ThreadPoolManager.class), provider, searchMetrics, "");
        String text = ReflectionTestUtils.invokeMethod(controller, "render");
        assertAll(
                () -> assertTrue(text.contains("audit_logs_consumed_total 100")),
                () -> assertTrue(text.contains("audit_logs_consume_enriched_total 100")),
                () -> assertTrue(text.contains("audit_logs_mysql_inserted_total 90")),
                () -> assertTrue(text.contains("audit_logs_mysql_aggregated_total 10")),
                () -> assertTrue(text.contains("audit_logs_consume_detect_dropped_total 3")),
                () -> assertTrue(text.contains("audit_logs_consume_persist_ms_total 42")),
                () -> assertTrue(text.contains("# TYPE audit_logs_consumed_total counter")),
                // 既有口径不得被改名/删除
                () -> assertTrue(text.contains("audit_logs_received_total")),
                () -> assertTrue(text.contains("audit_logs_persisted_total"))
        );
    }
}
