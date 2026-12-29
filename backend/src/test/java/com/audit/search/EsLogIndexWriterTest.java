package com.audit.search;

import com.audit.concurrent.ThreadPoolManager;
import com.audit.entity.AuditLog;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.http.HttpEntity;
import org.apache.http.client.entity.GzipCompressingEntity;
import org.apache.http.util.EntityUtils;
import org.elasticsearch.client.Request;
import org.elasticsearch.client.Response;
import org.elasticsearch.client.RestClient;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

/** OPT-C5：ES bulk 写入重试 / 压缩 / 统计 */
class EsLogIndexWriterTest {

    private static Response ok(boolean errors) throws Exception {
        Response resp = mock(Response.class);
        HttpEntity ent = mock(HttpEntity.class);
        when(ent.getContent()).thenReturn(
                new ByteArrayInputStream(("{\"errors\":" + errors + "}").getBytes(StandardCharsets.UTF_8)));
        when(resp.getEntity()).thenReturn(ent);
        return resp;
    }

    private static EsDocumentMapper docMapper() throws Exception {
        EsDocumentMapper m = mock(EsDocumentMapper.class);
        when(m.objectMapper()).thenReturn(new ObjectMapper());
        when(m.toDocument(any())).thenReturn(Map.of("eventId", "e1"));
        when(m.readMap(anyString())).thenReturn(Map.of("errors", false));
        return m;
    }

    private static AuditLog entity() {
        AuditLog e = new AuditLog();
        e.setEventId("e1");
        e.setId(1L);
        return e;
    }

    private static SearchProperties props() {
        SearchProperties p = new SearchProperties();
        p.setEsBulkSize(10);
        p.setEsBulkRetries(2);
        p.setEsBulkRetryBackoffMs(1);
        p.setEsBulkConcurrency(2);
        p.setEsTimeoutMs(1000);
        return p;
    }

    @Test
    void retriesThenSucceeds() throws Exception {
        RestClient client = mock(RestClient.class);
        Response okResp = ok(false);
        when(client.performRequest(any(Request.class)))
                .thenThrow(new IOException("429 Too Many Requests"))
                .thenReturn(okResp);
        EsLogIndexWriter writer = new EsLogIndexWriter(client, props(), docMapper(), mock(ThreadPoolManager.class));

        ReflectionTestUtils.invokeMethod(writer, "doWrite", List.of(entity()));

        verify(client, times(2)).performRequest(any(Request.class));
        assertEquals(1L, writer.stats().get("indexedTotal"));
        assertEquals(0L, writer.stats().get("failedTotal"));
        assertEquals(1L, writer.stats().get("retriedTotal"));
    }

    @Test
    void retriesExhaustedCountsFailure() throws Exception {
        RestClient client = mock(RestClient.class);
        when(client.performRequest(any(Request.class))).thenThrow(new IOException("still down"));
        EsLogIndexWriter writer = new EsLogIndexWriter(client, props(), docMapper(), mock(ThreadPoolManager.class));

        ReflectionTestUtils.invokeMethod(writer, "doWrite", List.of(entity()));

        verify(client, times(3)).performRequest(any(Request.class)); // 1 + retries(2)
        assertEquals(0L, writer.stats().get("indexedTotal"));
        assertEquals(1L, writer.stats().get("failedTotal"));
    }

    @Test
    void bulkItemErrorsAreTreatedAsFailureAndRetried() throws Exception {
        RestClient client = mock(RestClient.class);
        EsDocumentMapper dm = docMapper();
        when(dm.readMap(anyString()))
                .thenReturn(Map.of("errors", true))
                .thenReturn(Map.of("errors", false));
        Response okResp = ok(false);
        when(client.performRequest(any(Request.class))).thenReturn(okResp);
        EsLogIndexWriter writer = new EsLogIndexWriter(client, props(), dm, mock(ThreadPoolManager.class));

        ReflectionTestUtils.invokeMethod(writer, "doWrite", List.of(entity()));

        verify(client, times(2)).performRequest(any(Request.class));
        assertEquals(1L, writer.stats().get("indexedTotal"));
    }

    @Test
    void failFastDisablesRetry() throws Exception {
        RestClient client = mock(RestClient.class);
        when(client.performRequest(any(Request.class))).thenThrow(new IOException("boom"));
        SearchProperties p = props();
        p.setEsFailFast(true);
        EsLogIndexWriter writer = new EsLogIndexWriter(client, p, docMapper(), mock(ThreadPoolManager.class));

        ReflectionTestUtils.invokeMethod(writer, "doWrite", List.of(entity()));

        verify(client, times(1)).performRequest(any(Request.class));
        assertEquals(1L, writer.stats().get("failedTotal"));
    }

    @Test
    void gzipCompressionAppliedWhenEnabled() throws Exception {
        RestClient client = mock(RestClient.class);
        Response okResp = ok(false);
        when(client.performRequest(any(Request.class))).thenReturn(okResp);
        SearchProperties p = props();
        p.setEsBulkCompress(true);
        EsLogIndexWriter writer = new EsLogIndexWriter(client, p, docMapper(), mock(ThreadPoolManager.class));

        ReflectionTestUtils.invokeMethod(writer, "doWrite", List.of(entity()));

        ArgumentCaptor<Request> cap = ArgumentCaptor.forClass(Request.class);
        verify(client).performRequest(cap.capture());
        assertInstanceOf(GzipCompressingEntity.class, cap.getValue().getEntity());
    }

    @Test
    void plainEntityWhenCompressionDisabled() throws Exception {
        RestClient client = mock(RestClient.class);
        Response okResp = ok(false);
        when(client.performRequest(any(Request.class))).thenReturn(okResp);
        EsLogIndexWriter writer = new EsLogIndexWriter(client, props(), docMapper(), mock(ThreadPoolManager.class));

        ReflectionTestUtils.invokeMethod(writer, "doWrite", List.of(entity()));

        ArgumentCaptor<Request> cap = ArgumentCaptor.forClass(Request.class);
        verify(client).performRequest(cap.capture());
        assertFalse(cap.getValue().getEntity() instanceof GzipCompressingEntity);
        assertNotNull(cap.getValue().getEntity());
    }

    /** OPT-E3：流式 NDJSON 按字节上限切分 bulk，统计项完整记录 */
    @Test
    void bulkSplitByBytesAndStatsRecorded() throws Exception {
        RestClient client = mock(RestClient.class);
        when(client.performRequest(any(Request.class))).thenAnswer(inv -> ok(false));
        SearchProperties p = props();
        p.setEsBulkSize(100);
        p.setEsBulkMaxBytes(1024);
        EsLogIndexWriter writer = new EsLogIndexWriter(client, p, new EsDocumentMapper(), mock(ThreadPoolManager.class));

        java.util.List<AuditLog> batch = new java.util.ArrayList<>();
        for (int i = 0; i < 10; i++) {
            AuditLog e = entity();
            e.setEventId("evt-" + i);
            e.setRawMessage("x".repeat(300));
            batch.add(e);
        }
        ReflectionTestUtils.invokeMethod(writer, "doWrite", batch);

        ArgumentCaptor<Request> cap = ArgumentCaptor.forClass(Request.class);
        verify(client, atLeast(2)).performRequest(cap.capture());
        int docs = 0;
        for (Request r : cap.getAllValues()) {
            byte[] body = EntityUtils.toByteArray(r.getEntity());
            assertTrue(body.length <= 2048, "单请求应受字节上限约束: " + body.length);
            assertEquals('\n', body[body.length - 1], "bulk 必须以换行结尾");
            String text = new String(body, StandardCharsets.UTF_8);
            String[] lines = text.split("\n", -1);
            // 每条文档 2 行（action + doc），末尾空行拆出 2 个空串
            assertEquals(0, (lines.length - 2) % 2, "action/doc 必须成对: " + lines.length);
            for (int i = 0; i < lines.length - 2; i += 2) {
                assertTrue(lines[i].contains("\"index\":{"), lines[i]);
                assertTrue(lines[i].contains("\"_index\":\"audit-log-fulltext-write\""), lines[i]);
                assertTrue(lines[i].contains("\"_id\":\"evt-"), lines[i]);
                assertTrue(lines[i + 1].startsWith("{\"id\":1,"), lines[i + 1]);
                docs++;
            }
        }
        assertEquals(10, docs);
        Map<String, Object> st = writer.stats();
        assertEquals(10L, st.get("indexedTotal"));
        assertEquals(0L, st.get("failedTotal"));
        assertEquals((long) cap.getAllValues().size(), st.get("bulkRequests"));
        assertEquals(0L, st.get("bulkFailures"));
        assertTrue((Long) st.get("bytesTotal") > 0);
        assertEquals(0L, st.get("retriedTotal"));
        assertNotNull(st.get("bulkMsTotal"));
    }
}
