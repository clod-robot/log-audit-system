package com.audit.collector.controller;

import com.audit.collector.core.IngestPipeline;
import com.audit.collector.core.IngestRateLimiter;
import com.audit.collector.entity.CollectDatasource;
import com.audit.collector.mapper.CollectDatasourceMapper;
import com.audit.common.Result;
import com.audit.concurrent.MetricsCollector;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.*;

/** V4/V5：HTTP 接入通道限流（429）与超长报文直接拒绝（413，不截断入库） */
class HttpIngestControllerTest {

    private static final String TOKEN = "test-token-123";

    private static String sha256(String v) throws Exception {
        byte[] d = MessageDigest.getInstance("SHA-256").digest(v.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        for (byte b : d) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private CollectDatasource source() throws Exception {
        CollectDatasource ds = new CollectDatasource();
        ds.setId(7L);
        ds.setSourceName("http-src");
        ds.setAccessTokenHash(sha256(TOKEN));
        return ds;
    }

    private HttpIngestController controller(CollectDatasourceMapper mapper, IngestPipeline pipeline, IngestRateLimiter limiter) {
        return new HttpIngestController(mapper, pipeline, new ObjectMapper(), limiter);
    }

    @Test
    void invalidTokenRejectedWith401() {
        CollectDatasourceMapper mapper = mock(CollectDatasourceMapper.class);
        when(mapper.selectHttpEnabled()).thenReturn(List.of());
        IngestPipeline pipeline = mock(IngestPipeline.class);
        HttpIngestController c = controller(mapper, pipeline, new IngestRateLimiter(60, new MetricsCollector()));
        Result<Map<String, Object>> r = c.ingest("bad-token", "hello", new MockHttpServletRequest());
        assertEquals(401, r.getCode());
    }

    @Test
    void oversizedBodyRejectedWith413AndNeverIngested() throws Exception {
        CollectDatasourceMapper mapper = mock(CollectDatasourceMapper.class);
        when(mapper.selectHttpEnabled()).thenReturn(List.of(source()));
        IngestPipeline pipeline = mock(IngestPipeline.class);
        HttpIngestController c = controller(mapper, pipeline, new IngestRateLimiter(60, new MetricsCollector()));

        String huge = "{\"a\":\"" + "x".repeat(2 * 1024 * 1024) + "\"}";
        Result<Map<String, Object>> r = c.ingest(TOKEN, huge, new MockHttpServletRequest());
        assertEquals(413, r.getCode(), "超长报文必须直接拒绝而不是截断后按行入库");
        verify(pipeline, never()).ingest(any(), anyLong());
    }

    @Test
    void tooManyRecordsRejectedWith413BeforeIngest() throws Exception {
        CollectDatasourceMapper mapper = mock(CollectDatasourceMapper.class);
        when(mapper.selectHttpEnabled()).thenReturn(List.of(source()));
        IngestPipeline pipeline = mock(IngestPipeline.class);
        HttpIngestController c = controller(mapper, pipeline, new IngestRateLimiter(60, new MetricsCollector()));
        c.setMaxItems(2);
        String array = "[{\"message\":\"a\"},{\"message\":\"b\"},{\"message\":\"c\"}]";
        Result<Map<String, Object>> r = c.ingest(TOKEN, array, new MockHttpServletRequest());
        assertEquals(413, r.getCode());
        assertTrue(String.valueOf(r.getMessage()).contains("上限"));
        verify(pipeline, never()).ingest(any(), anyLong());
    }

    @Test
    void rateLimitReturns429AndCountsMetric() throws Exception {
        CollectDatasourceMapper mapper = mock(CollectDatasourceMapper.class);
        when(mapper.selectHttpEnabled()).thenReturn(List.of(source()));
        IngestPipeline pipeline = mock(IngestPipeline.class);
        MetricsCollector metrics = new MetricsCollector();
        HttpIngestController c = controller(mapper, pipeline, new IngestRateLimiter(1, metrics));
        MockHttpServletRequest req = new MockHttpServletRequest();

        Result<Map<String, Object>> first = c.ingest(TOKEN, "plain log line", req);
        assertEquals(200, first.getCode(), "配额内请求放行");
        Result<Map<String, Object>> second = c.ingest(TOKEN, "plain log line", req);
        assertEquals(429, second.getCode(), "超过每分钟配额返回 429");
        assertEquals(1L, metrics.get(IngestRateLimiter.METRIC_RATE_LIMITED));
        // 限流发生在正文解析之前：第二次请求不得进入流水线
        verify(pipeline, atMost(1)).ingest(any(), anyLong());
    }
}
