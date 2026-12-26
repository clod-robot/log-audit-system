package com.audit.collector.core;

import com.audit.collector.model.NormalizedLogEvent;
import com.audit.concurrent.MetricsCollector;
import com.audit.concurrent.RingBuffer;
import com.audit.concurrent.ThreadPoolManager;
import com.audit.kafka.LogProducer;
import com.audit.normalizer.aggregate.LogAggregator;
import com.audit.rule.RuleEngine;
import com.audit.search.SearchProperties;
import com.audit.service.LogService;
import com.audit.threatintel.ThreatIntelService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.kafka.support.SendResult;

import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** REL-02：发送成功才累加计数、失败计失败指标；PERF-03：威胁情报匹配走独立 tiMatchPool。 */
class IngestPipelineTest {

    private RingBuffer<Map<String, Object>> ringBuffer;
    private LogProducer logProducer;
    private MetricsCollector metrics;
    private ThreadPoolManager poolManager;
    private LogService logService;
    private RuleEngine ruleEngine;
    private CollectStatsService statsService;
    private LogAggregator logAggregator;
    private SearchProperties searchProperties;
    private ThreatIntelService threatIntelService;
    private ExecutorService writePool;
    private ExecutorService tiMatchPool;
    private ExecutorService alertPool;
    private IngestPipeline pipeline;

    @SuppressWarnings("unchecked")
    @BeforeEach
    void setUp() {
        ringBuffer = mock(RingBuffer.class);
        logProducer = mock(LogProducer.class);
        metrics = new MetricsCollector();
        poolManager = mock(ThreadPoolManager.class);
        logService = mock(LogService.class);
        ruleEngine = mock(RuleEngine.class);
        statsService = mock(CollectStatsService.class);
        logAggregator = mock(LogAggregator.class);
        searchProperties = new SearchProperties();
        searchProperties.setRawChannelEnabled(true);
        threatIntelService = mock(ThreatIntelService.class);

        writePool = directExecutor();
        tiMatchPool = directExecutor();
        alertPool = mock(ExecutorService.class);
        when(poolManager.getWritePool()).thenReturn(writePool);
        when(poolManager.getTiMatchPool()).thenReturn(tiMatchPool);
        when(poolManager.getAlertPool()).thenReturn(alertPool);

        when(ringBuffer.publish(any())).thenReturn(true);
        when(logAggregator.classify(any())).thenReturn(new LogAggregator.Outcome(false, "E1", 1L));

        pipeline = new IngestPipeline(ringBuffer, logProducer, metrics, poolManager, logService,
                ruleEngine, statsService, logAggregator, searchProperties, threatIntelService);
    }

    private static ExecutorService directExecutor() {
        ExecutorService pool = mock(ExecutorService.class);
        when(pool.submit(any(Runnable.class))).thenAnswer(inv -> {
            ((Runnable) inv.getArgument(0)).run();
            return CompletableFuture.completedFuture(null);
        });
        return pool;
    }

    private static NormalizedLogEvent event() {
        return NormalizedLogEvent.builder()
                .eventId("E1")
                .logType("syslog")
                .message("hello")
                .rawMessage("raw hello")
                .build();
    }

    private static CompletableFuture<SendResult<String, Object>> sendOk() {
        return CompletableFuture.completedFuture(null);
    }

    @Test
    void rawSentCountIncreasesOnlyOnSendSuccess() {
        when(logProducer.send(anyString(), anyString(), any())).thenReturn(sendOk());

        pipeline.ingest(event(), 1L);

        assertEquals(1, metrics.get("logs.raw_sent"));
        assertEquals(0, metrics.get("logs.raw_dropped"));
    }

    @Test
    void asyncSendFailureIncreasesDroppedNotSent() {
        CompletableFuture<SendResult<String, Object>> failed =
                CompletableFuture.failedFuture(new RuntimeException("kafka down"));
        when(logProducer.send(anyString(), anyString(), any())).thenReturn(failed);

        pipeline.ingest(event(), 1L);

        assertEquals(0, metrics.get("logs.raw_sent"), "发送失败不得增加成功计数");
        assertEquals(1, metrics.get("logs.raw_dropped"));
    }

    @Test
    void syncSendExceptionIncreasesDroppedNotSent() {
        when(logProducer.send(anyString(), anyString(), any()))
                .thenThrow(new RuntimeException("sync failure"));

        pipeline.ingest(event(), 1L);

        assertEquals(0, metrics.get("logs.raw_sent"));
        assertEquals(1, metrics.get("logs.raw_dropped"));
    }

    @Test
    void threatIntelMatchUsesDedicatedPoolNotAlertPool() {
        when(logProducer.send(anyString(), anyString(), any())).thenReturn(sendOk());

        pipeline.ingest(event(), 1L);

        verify(tiMatchPool).submit(any(Runnable.class));
        verify(threatIntelService).onLog(anyMap());
        verify(alertPool, never()).submit(any(Runnable.class));
    }

    @Test
    void tiPoolRejectionCountsDropped() {
        when(logProducer.send(anyString(), anyString(), any())).thenReturn(sendOk());
        when(tiMatchPool.submit(any(Runnable.class))).thenThrow(new RejectedExecutionException("full"));

        pipeline.ingest(event(), 1L);

        assertEquals(1, metrics.get("ti.pool_dropped"));
    }
}
