package com.audit.threatintel;

import com.audit.concurrent.ThreadPoolManager;
import com.audit.config.ThreatIntelProperties;
import com.audit.detection.AlertSuppressionService;
import com.audit.entity.ThreatFeed;
import com.audit.entity.ThreatIoc;
import com.audit.mapper.IocHitMapper;
import com.audit.mapper.SecurityRuleMapper;
import com.audit.mapper.ThreatFeedMapper;
import com.audit.mapper.ThreatIocMapper;
import com.audit.security.SsrfSafeHttpClient;
import com.audit.service.AlertService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.mockito.MockedStatic;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.transaction.support.TransactionCallback;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/**
 * BUG-08 / PERF-05：先解析后事务替换、解析失败保留旧数据、空结果默认不清空、
 * HashSet 去重与分批 upsert、上限截断。
 */
class ThreatIntelServiceTest {

    private ThreatIntelProperties props;
    private ThreatIocMapper iocMapper;
    private ThreatFeedMapper feedMapper;
    private ThreatIntelService service;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        props = new ThreatIntelProperties();
        iocMapper = mock(ThreatIocMapper.class);
        feedMapper = mock(ThreatFeedMapper.class);
        IocHitMapper hitMapper = mock(IocHitMapper.class);
        SecurityRuleMapper ruleMapper = mock(SecurityRuleMapper.class);
        AlertService alertService = mock(AlertService.class);
        RedisTemplate<String, Object> redisTemplate = mock(RedisTemplate.class);
        ThreadPoolManager poolManager = mock(ThreadPoolManager.class);
        AlertSuppressionService suppressionService = mock(AlertSuppressionService.class);
        RetroHuntService retroHuntService = mock(RetroHuntService.class);
        ThreatFeedSecretService feedSecretService = mock(ThreatFeedSecretService.class);
        when(feedSecretService.reveal(any())).thenReturn("");
        when(iocMapper.selectAllEnabled()).thenReturn(List.of());
        service = new ThreatIntelService(props, iocMapper, feedMapper, hitMapper, ruleMapper,
                alertService, redisTemplate, poolManager, suppressionService, retroHuntService,
                feedSecretService);
    }

    private static ThreatFeed feed(String code, String format) {
        ThreatFeed f = new ThreatFeed();
        f.setId(1L);
        f.setFeedCode(code);
        f.setFeedUrl("https://feed.example.com/data");
        f.setFeedFormat(format);
        f.setIocType("ip");
        f.setEnabled(1);
        return f;
    }

    private static SsrfSafeHttpClient.HttpResult ok(String body) {
        return new SsrfSafeHttpClient.HttpResult(200, body);
    }

    @Test
    void parseFailureKeepsOldDataAndNeverDeletes() {
        when(feedMapper.selectByCode("FEED")).thenReturn(feed("FEED", "json"));
        try (MockedStatic<SsrfSafeHttpClient> http = mockStatic(SsrfSafeHttpClient.class)) {
            http.when(() -> SsrfSafeHttpClient.request(anyString(), anyString(), any(), any(), anyInt(), anyInt()))
                    .thenReturn(ok("{not json"));

            assertThrows(FeedParseException.class, () -> service.pullFeed("FEED"));
            verify(iocMapper, never()).deleteBySource(anyString());
            verify(iocMapper, never()).upsertBatch(anyList());
            verify(feedMapper).updatePullResult(eq(1L), any(), eq("FAILED"), eq(0));
        }
    }

    @Test
    void unexpectedStructureFailsAndKeepsOldData() {
        when(feedMapper.selectByCode("FEED")).thenReturn(feed("FEED", "json"));
        try (MockedStatic<SsrfSafeHttpClient> http = mockStatic(SsrfSafeHttpClient.class)) {
            http.when(() -> SsrfSafeHttpClient.request(anyString(), anyString(), any(), any(), anyInt(), anyInt()))
                    .thenReturn(ok("{\"unexpected\":true}"));

            assertThrows(FeedParseException.class, () -> service.pullFeed("FEED"));
            verify(iocMapper, never()).deleteBySource(anyString());
            verify(iocMapper, never()).upsertBatch(anyList());
        }
    }

    @Test
    void emptyResultDoesNotClearByDefault() {
        when(feedMapper.selectByCode("FEED")).thenReturn(feed("FEED", "json"));
        try (MockedStatic<SsrfSafeHttpClient> http = mockStatic(SsrfSafeHttpClient.class)) {
            http.when(() -> SsrfSafeHttpClient.request(anyString(), anyString(), any(), any(), anyInt(), anyInt()))
                    .thenReturn(ok("{\"results\":[]}"));

            assertEquals(0, service.pullFeed("FEED"));
            verify(iocMapper, never()).deleteBySource(anyString());
            verify(iocMapper, never()).upsertBatch(anyList());
            verify(feedMapper).updatePullResult(eq(1L), any(), eq("SKIPPED"), eq(0));
        }
    }

    @Test
    void emptyResultClearsOnlyWhenAllowEmptyTrue() {
        when(feedMapper.selectByCode("FEED")).thenReturn(feed("FEED", "json"));
        try (MockedStatic<SsrfSafeHttpClient> http = mockStatic(SsrfSafeHttpClient.class)) {
            http.when(() -> SsrfSafeHttpClient.request(anyString(), anyString(), any(), any(), anyInt(), anyInt()))
                    .thenReturn(ok("{\"results\":[]}"));

            assertEquals(0, service.pullFeed("FEED", true));
            verify(iocMapper).deleteBySource("feed");
            verify(iocMapper, never()).upsertBatch(anyList());
            verify(feedMapper).updatePullResult(eq(1L), any(), eq("OK"), eq(0));
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void successParsesDedupsThenReplacesInOrder() {
        when(feedMapper.selectByCode("FEED")).thenReturn(feed("FEED", "json"));
        String body = "{\"results\":[{\"entries\":["
                + "{\"type\":\"ipv4\",\"ip\":\"1.2.3.4\"},"
                + "{\"type\":\"ipv4\",\"ip\":\"1.2.3.4\"},"
                + "{\"type\":\"domain\",\"domain\":\"Evil.COM\"}"
                + "]}]}";
        try (MockedStatic<SsrfSafeHttpClient> http = mockStatic(SsrfSafeHttpClient.class)) {
            http.when(() -> SsrfSafeHttpClient.request(anyString(), anyString(), any(), any(), anyInt(), anyInt()))
                    .thenReturn(ok(body));

            assertEquals(2, service.pullFeed("FEED"));

            InOrder order = inOrder(iocMapper);
            order.verify(iocMapper).deleteBySource("feed");
            ArgumentCaptor<List<ThreatIoc>> cap = ArgumentCaptor.forClass(List.class);
            order.verify(iocMapper).upsertBatch(cap.capture());
            List<ThreatIoc> batch = cap.getValue();
            assertEquals(2, batch.size(), "重复 IOC 只入库一次");
            Set<String> keys = batch.stream().map(i -> i.getIocType() + "|" + i.getIocValue()).collect(Collectors.toSet());
            assertEquals(Set.of("ip|1.2.3.4", "domain|evil.com"), keys);
            assertTrue(batch.stream().allMatch(i -> i.getId() != null), "批量 upsert 前必须分配主键");
            verify(feedMapper).updatePullResult(eq(1L), any(), eq("OK"), eq(2));
        }
    }

    @Test
    void replaceRunsInsideTransactionTemplate() {
        when(feedMapper.selectByCode("FEED")).thenReturn(feed("FEED", "json"));
        TransactionTemplate tx = mock(TransactionTemplate.class);
        when(tx.execute(any(TransactionCallback.class))).thenAnswer(inv -> {
            TransactionCallback<?> cb = inv.getArgument(0);
            return cb.doInTransaction(mock(org.springframework.transaction.TransactionStatus.class));
        });
        service.txTemplate = tx;
        String body = "{\"results\":[{\"entries\":[{\"type\":\"ipv4\",\"ip\":\"9.9.9.9\"}]}]}";
        try (MockedStatic<SsrfSafeHttpClient> http = mockStatic(SsrfSafeHttpClient.class)) {
            http.when(() -> SsrfSafeHttpClient.request(anyString(), anyString(), any(), any(), anyInt(), anyInt()))
                    .thenReturn(ok(body));

            assertEquals(1, service.pullFeed("FEED"));
            verify(tx).execute(any(TransactionCallback.class));
            verify(iocMapper).deleteBySource("feed");
            verify(iocMapper).upsertBatch(anyList());
        }
    }

    @Test
    void batchWriteFailurePropagatesAndMarksFailed() {
        when(feedMapper.selectByCode("FEED")).thenReturn(feed("FEED", "json"));
        when(iocMapper.upsertBatch(anyList())).thenThrow(new IllegalStateException("db down"));
        String body = "{\"results\":[{\"entries\":[{\"type\":\"ipv4\",\"ip\":\"9.9.9.9\"}]}]}";
        try (MockedStatic<SsrfSafeHttpClient> http = mockStatic(SsrfSafeHttpClient.class)) {
            http.when(() -> SsrfSafeHttpClient.request(anyString(), anyString(), any(), any(), anyInt(), anyInt()))
                    .thenReturn(ok(body));

            assertThrows(IllegalStateException.class, () -> service.pullFeed("FEED"));
            verify(feedMapper).updatePullResult(eq(1L), any(), eq("FAILED"), eq(0));
        }
    }

    @Test
    void truncatesWhenExceedingMaxIocsPerPull() {
        props.setMaxIocsPerPull(2);
        when(feedMapper.selectByCode("FEED")).thenReturn(feed("FEED", "json"));
        String body = "{\"results\":[{\"entries\":["
                + "{\"type\":\"ipv4\",\"ip\":\"1.1.1.1\"},"
                + "{\"type\":\"ipv4\",\"ip\":\"2.2.2.2\"},"
                + "{\"type\":\"ipv4\",\"ip\":\"3.3.3.3\"}"
                + "]}]}";
        try (MockedStatic<SsrfSafeHttpClient> http = mockStatic(SsrfSafeHttpClient.class)) {
            http.when(() -> SsrfSafeHttpClient.request(anyString(), anyString(), any(), any(), anyInt(), anyInt()))
                    .thenReturn(ok(body));

            assertEquals(2, service.pullFeed("FEED"));
            ArgumentCaptor<List<ThreatIoc>> cap = ArgumentCaptor.forClass(List.class);
            verify(iocMapper).upsertBatch(cap.capture());
            assertEquals(2, cap.getValue().size());
            verify(feedMapper).updatePullResult(eq(1L), any(), eq("TRUNCATED"), eq(2));
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void importIocsDedupsAndBatchesEvery500() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 1201; i++) {
            sb.append("10.0.").append(i / 256).append('.').append(i % 256).append('\n');
        }
        int saved = service.importIocs(sb.toString(), "text", "ip", "manual", null);
        assertEquals(1201, saved);
        ArgumentCaptor<List<ThreatIoc>> cap = ArgumentCaptor.forClass(List.class);
        verify(iocMapper, times(3)).upsertBatch(cap.capture());
        assertEquals(List.of(500, 500, 201),
                cap.getAllValues().stream().map(List::size).collect(Collectors.toList()));
        verify(iocMapper, never()).upsert(any());
    }

    @Test
    @SuppressWarnings("unchecked")
    void duplicateIocsOnlyPersistedOnce() {
        String content = "1.2.3.4\n1.2.3.4\n1.2.3.4\n5.6.7.8\n";
        assertEquals(2, service.importIocs(content, "text", "ip", "manual", null));
        ArgumentCaptor<List<ThreatIoc>> cap = ArgumentCaptor.forClass(List.class);
        verify(iocMapper, times(1)).upsertBatch(cap.capture());
        assertEquals(2, cap.getValue().size());
    }

    @Test
    void importOverMaxImportBytesRejected() {
        props.setMaxImportBytes(8);
        assertThrows(IllegalArgumentException.class,
                () -> service.importIocs("1.2.3.4\n5.6.7.8\n", "text", "ip", "manual", null));
        verify(iocMapper, never()).upsertBatch(anyList());
    }
}
