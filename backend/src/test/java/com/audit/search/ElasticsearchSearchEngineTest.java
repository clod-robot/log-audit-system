package com.audit.search;

import com.audit.common.PageResult;
import com.audit.entity.AuditLog;
import com.audit.metrics.SearchMetrics;
import com.audit.query.AuditLogQuery;
import com.audit.security.DataScopeHelper;
import org.apache.http.entity.ByteArrayEntity;
import org.elasticsearch.client.Request;
import org.elasticsearch.client.Response;
import org.elasticsearch.client.RestClient;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

/**
 * R1：ElasticsearchSearchEngine 的请求构造断言（不连真实 ES）。
 * 覆盖：候选周索引裁剪、回退整别名、track_total_hits 上限、深分页保护、指标记录、聚合 terms 请求与范围过滤。
 */
@SuppressWarnings("unchecked")
class ElasticsearchSearchEngineTest {

    private RestClient restClient;
    private SearchProperties props;
    private EsIndexManager indexManager;
    private SearchMetrics metrics;
    private ElasticsearchSearchEngine engine;

    private static final String HIT_JSON = "{\"hits\":{\"total\":{\"value\":1},\"hits\":[{\"_source\":{\"id\":7,"
            + "\"logTime\":\"2026-12-21 10:00:00\",\"rawMessage\":\"hello\",\"userName\":\"alice\"}}]}}";
    private static final String AGG_JSON = "{\"hits\":{\"total\":{\"value\":0},\"hits\":[]},"
            + "\"aggregations\":{\"by_field\":{\"buckets\":[{\"key\":\"10.0.0.1\",\"doc_count\":5},"
            + "{\"key\":\"10.0.0.2\",\"doc_count\":2}]}}}";

    @BeforeEach
    void setUp() throws Exception {
        restClient = mock(RestClient.class);
        props = new SearchProperties();
        indexManager = mock(EsIndexManager.class);
        metrics = new SearchMetrics();
        engine = new ElasticsearchSearchEngine(restClient, props, new EsDocumentMapper(), indexManager, metrics);

        when(indexManager.listIndices("audit-log-fulltext")).thenReturn(List.of(
                "audit-log-fulltext-ngram-2026W50-010000",
                "audit-log-fulltext-ngram-2026W51-010000",
                "audit-log-fulltext-ngram-2026W52-010000"));
    }

    private static Response resp(String json) throws Exception {
        Response r = mock(Response.class);
        when(r.getEntity()).thenReturn(new ByteArrayEntity(json.getBytes(StandardCharsets.UTF_8)));
        return r;
    }

    private Request captureRequest() throws Exception {
        ArgumentCaptor<Request> cap = ArgumentCaptor.forClass(Request.class);
        verify(restClient, atLeastOnce()).performRequest(cap.capture());
        return cap.getValue();
    }

    private static String bodyOf(Request req) throws Exception {
        var out = new java.io.ByteArrayOutputStream();
        req.getEntity().writeTo(out);
        return out.toString(StandardCharsets.UTF_8);
    }

    @Test
    void prunesCandidateIndicesByTimeRange() throws Exception {
        Response hitResp = resp(HIT_JSON);
        when(restClient.performRequest(any(Request.class))).thenReturn(hitResp);
        AuditLogQuery q = new AuditLogQuery();
        q.startTime = LocalDateTime.of(2026, 12, 21, 0, 0, 0);
        q.endTime = LocalDateTime.of(2026, 12, 21, 23, 59, 59);

        PageResult<AuditLog> r = engine.search(q, 1, 20);

        assertEquals(1, r.getTotal());
        Request req = captureRequest();
        assertEquals("/audit-log-fulltext-ngram-2026W52-010000/_search", req.getEndpoint());
        assertTrue(metrics.count() >= 1);
    }

    @Test
    void pruningCanBeDisabledToRollBackToAlias() throws Exception {
        Response hitResp = resp(HIT_JSON);
        when(restClient.performRequest(any(Request.class))).thenReturn(hitResp);
        props.setEsPruneIndices(false);
        AuditLogQuery q = new AuditLogQuery();
        q.startTime = LocalDateTime.of(2026, 12, 21, 0, 0, 0);
        q.endTime = LocalDateTime.of(2026, 12, 21, 23, 59, 59);

        engine.search(q, 1, 20);

        Request req = captureRequest();
        assertEquals("/audit-log-fulltext/_search", req.getEndpoint());
        verify(indexManager, never()).listIndices(any());
    }

    @Test
    void fallsBackToAliasWithoutTimeRangeAndSetsTrackTotalHitsCap() throws Exception {
        Response hitResp = resp(HIT_JSON);
        when(restClient.performRequest(any(Request.class))).thenReturn(hitResp);
        AuditLogQuery q = new AuditLogQuery();
        props.setEsTrackTotalHits(500);

        engine.search(q, 1, 20);

        Request req = captureRequest();
        assertEquals("/audit-log-fulltext/_search", req.getEndpoint());
        assertTrue(bodyOf(req).contains("\"track_total_hits\":500"));
    }

    @Test
    void deepPagingBeyondWindowRejectedBeforeHittingEs() {
        AuditLogQuery q = new AuditLogQuery();
        props.setEsMaxResultWindow(10000);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> engine.search(q, 600, 20)); // from=11980, +20 > 10000
        assertTrue(e.getMessage().contains("翻页过深"));
        verifyNoInteractions(restClient);
        // 参数校验在访问 ES 之前拦截：不计入 ES 检索指标
        assertEquals(0, metrics.count());
        assertEquals(0, metrics.errors());
    }

    @Test
    void recordsLatencyAndSlowQueryIntoMetrics() throws Exception {
        props.setEsSlowQueryMs(5);
        when(restClient.performRequest(any(Request.class))).thenAnswer(inv -> {
            Thread.sleep(20);
            return resp(HIT_JSON);
        });
        engine.search(new AuditLogQuery(), 1, 20);
        assertEquals(1, metrics.count());
        assertEquals(1, metrics.slow());
        assertEquals(0, metrics.errors());
        assertNotNull(metrics.count());
    }

    @Test
    void failedSearchCountsErrorAndWrapsException() throws Exception {
        when(restClient.performRequest(any(Request.class))).thenThrow(new java.io.IOException("boom"));
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> engine.search(new AuditLogQuery(), 1, 20));
        assertTrue(e.getMessage().contains("ES 检索 IO 异常"));
        assertEquals(1, metrics.errors());
        assertEquals(1, metrics.count());
        assertEquals(0, metrics.slow());
    }

    @Test
    void aggregateBuildsTermsAggWithScopeFilterAndParsesBuckets() throws Exception {
        Response aggResp = resp(AGG_JSON);
        when(restClient.performRequest(any(Request.class))).thenReturn(aggResp);
        AuditLogQuery q = new AuditLogQuery();
        q.scope = new DataScopeHelper.Scope("SELF", "alice", null, false);
        q.startTime = LocalDateTime.of(2026, 12, 21, 0, 0, 0);
        q.endTime = LocalDateTime.of(2026, 12, 21, 23, 59, 59);

        Map<String, Object> out = engine.aggregate(q, "sourceIp", 10);

        assertEquals("sourceIp", out.get("field"));
        List<Map<String, Object>> buckets = (List<Map<String, Object>>) out.get("buckets");
        assertEquals(2, buckets.size());
        assertEquals("10.0.0.1", buckets.get(0).get("value"));
        assertEquals(5L, buckets.get(0).get("count"));

        String body = bodyOf(captureRequest());
        assertTrue(body.contains("\"size\":0"));
        assertTrue(body.contains("\"field\":\"sourceIp\""));
        assertTrue(body.contains("\"terms\""));
        // 数据范围过滤必须下推到聚合查询里（与检索一致，不得越权）
        assertTrue(body.contains("\"userName\":\"alice\""));
    }

    @Test
    void aggregateRejectsNonWhitelistedField() {
        assertThrows(IllegalArgumentException.class, () -> engine.aggregate(new AuditLogQuery(), "rawMessage", 10));
        assertThrows(IllegalArgumentException.class, () -> engine.aggregate(new AuditLogQuery(), "extraJson", 10));
        verifyNoInteractions(restClient);
    }
}
