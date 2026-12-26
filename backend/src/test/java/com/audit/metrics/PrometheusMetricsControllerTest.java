package com.audit.metrics;

import com.audit.concurrent.MetricsCollector;
import com.audit.concurrent.ThreadPoolManager;
import com.audit.search.EsLogIndexWriter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

/** R1 运行指标端点：渲染内容、令牌校验、仅回环兜底 */
class PrometheusMetricsControllerTest {

    private MetricsCollector collector;
    private ThreadPoolManager poolManager;
    private ObjectProvider<EsLogIndexWriter> writerProvider;
    private SearchMetrics searchMetrics;
    private EsLogIndexWriter writer;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        collector = new MetricsCollector();
        poolManager = mock(ThreadPoolManager.class);
        when(poolManager.metrics()).thenReturn(Map.of(
                "parse", Map.of("queue", 3, "active", 1, "poolSize", 4),
                "alert", Map.of("queue", 0, "active", 2, "poolSize", 4),
                "write", "virtual-thread"));
        writer = mock(EsLogIndexWriter.class);
        when(writer.stats()).thenReturn(Map.of("indexedTotal", 1200L, "failedTotal", 4L));
        writerProvider = mock(ObjectProvider.class);
        when(writerProvider.getIfAvailable()).thenReturn(writer);
        searchMetrics = new SearchMetrics();
    }

    private PrometheusMetricsController controller(String token) {
        return new PrometheusMetricsController(collector, poolManager, writerProvider, searchMetrics, token);
    }

    private static MockHttpServletRequest loopback() {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setRemoteAddr("127.0.0.1");
        return req;
    }

    @Test
    void rendersAllRequiredMetricFamilies() {
        collector.increment("logs.received");
        collector.add("logs.received", 6);
        collector.add("logs.persisted", 5);
        collector.add("logs.backpressure", 1);
        collector.add("logs.raw_sent", 4);
        collector.add("logs.raw_dropped", 2);
        collector.add("alerts.raised", 3);
        collector.add("alerts.eval.dropped", 1);
        collector.add("ti.pool_dropped", 9);
        collector.add("alerts.posthook_failed", 2);
        collector.add("ingest.rate_limited", 4);
        collector.add("netflow.packets_received", 9);
        collector.add("netflow.decoded", 7);
        collector.add("netflow.dropped", 2);
        collector.add("netflow.unknown_template", 1);
        searchMetrics.record(30, false, false);
        searchMetrics.record(120, false, false);
        searchMetrics.record(900, false, true);
        searchMetrics.record(50, true, false);

        ResponseEntity<String> resp = controller("").metrics(loopback());
        assertEquals(HttpStatus.OK, resp.getStatusCode());
        String body = resp.getBody();
        assertNotNull(body);

        assertTrue(body.contains("audit_logs_received_total 7"));
        assertTrue(body.contains("audit_logs_persisted_total 5"));
        assertTrue(body.contains("audit_logs_backpressure_total 1"));
        assertTrue(body.contains("audit_logs_raw_sent_total 4"));
        assertTrue(body.contains("audit_logs_raw_dropped_total 2"));
        assertTrue(body.contains("audit_alerts_raised_total 3"));
        assertTrue(body.contains("audit_alerts_eval_dropped_total 1"));
        assertTrue(body.contains("audit_threatintel_pool_dropped_total 9"));
        // 审查整改：告警后置失败计数（B3）与接入限流拒绝计数（V4）
        assertTrue(body.contains("audit_alerts_posthook_failed_total 2"));
        assertTrue(body.contains("audit_logs_ingest_rate_limited_total 4"));
        assertTrue(body.contains("audit_netflow_packets_received_total 9"));
        assertTrue(body.contains("audit_netflow_decoded_total 7"));
        assertTrue(body.contains("audit_netflow_dropped_total 2"));
        assertTrue(body.contains("audit_netflow_unknown_template_total 1"));
        assertTrue(body.contains("audit_pool_queue_depth{pool=\"parse\"} 3"));
        assertTrue(body.contains("audit_pool_active_tasks{pool=\"parse\"} 1"));
        assertTrue(body.contains("audit_pool_active_tasks{pool=\"alert\"} 2"));
        assertTrue(body.contains("audit_es_index_write_total 1200"));
        assertTrue(body.contains("audit_es_index_write_failed_total 4"));
        assertTrue(body.contains("audit_es_search_requests_total 4"));
        assertTrue(body.contains("audit_es_search_errors_total 1"));
        assertTrue(body.contains("audit_es_search_slow_queries_total 1"));
        // 累计桶：30、50ms 落在 le=50 → 2；120ms 追加 → le=100 为 2、le=200 为 3；900ms → le=1000 为 4
        assertTrue(body.contains("audit_es_search_duration_ms_bucket{le=\"50\"} 2"));
        assertTrue(body.contains("audit_es_search_duration_ms_bucket{le=\"100\"} 2"));
        assertTrue(body.contains("audit_es_search_duration_ms_bucket{le=\"200\"} 3"));
        assertTrue(body.contains("audit_es_search_duration_ms_bucket{le=\"1000\"} 4"));
        assertTrue(body.contains("audit_es_search_duration_ms_bucket{le=\"+Inf\"} 4"));
        assertTrue(body.contains("audit_es_search_duration_ms_count 4"));
        assertTrue(body.contains("audit_jvm_memory_used_bytes "));
        assertTrue(body.contains("audit_jvm_threads_live "));
        assertTrue(body.contains("audit_es_search_duration_ms_bucket{le=\"5000\"} 4"));
        // BUG-10：同名指标族只输出 histogram，不得同时出现 summary 与 histogram 导致 _sum 重复
        assertFalse(body.contains("# TYPE audit_es_search_duration_ms summary"));
        assertTrue(body.contains("# TYPE audit_es_search_duration_ms histogram"));
        assertEquals(1, countOccurrences(body, "audit_es_search_duration_ms_sum "),
                "audit_es_search_duration_ms_sum 只能出现一次");
        assertEquals(1, countOccurrences(body, "audit_es_search_duration_ms_count "));
    }

    private static int countOccurrences(String text, String needle) {
        int count = 0;
        int idx = 0;
        while ((idx = text.indexOf(needle, idx)) >= 0) {
            count++;
            idx += needle.length();
        }
        return count;
    }

    @Test
    void withoutTokenOnlyLoopbackAllowed() {
        PrometheusMetricsController c = controller("");
        MockHttpServletRequest remote = new MockHttpServletRequest();
        remote.setRemoteAddr("10.20.30.40");
        ResponseEntity<String> denied = c.metrics(remote);
        assertEquals(HttpStatus.FORBIDDEN, denied.getStatusCode());

        ResponseEntity<String> ok = c.metrics(loopback());
        assertEquals(HttpStatus.OK, ok.getStatusCode());
        // IPv6 回环
        MockHttpServletRequest v6 = new MockHttpServletRequest();
        v6.setRemoteAddr("0:0:0:0:0:0:0:1");
        assertEquals(HttpStatus.OK, c.metrics(v6).getStatusCode());
    }

    @Test
    void bearerTokenEnforcedWhenConfigured() {
        PrometheusMetricsController c = controller("s3cret-token");
        // 无头
        assertEquals(HttpStatus.FORBIDDEN, c.metrics(loopback()).getStatusCode());
        // 错令牌（即使回环也拒绝）
        MockHttpServletRequest wrong = loopback();
        wrong.addHeader(HttpHeaders.AUTHORIZATION, "Bearer nope");
        assertEquals(HttpStatus.FORBIDDEN, c.metrics(wrong).getStatusCode());
        // 正确令牌
        MockHttpServletRequest right = new MockHttpServletRequest();
        right.setRemoteAddr("10.20.30.40");
        right.addHeader(HttpHeaders.AUTHORIZATION, "Bearer s3cret-token");
        ResponseEntity<String> ok = c.metrics(right);
        assertEquals(HttpStatus.OK, ok.getStatusCode());
        assertTrue(ok.getBody().contains("audit_es_search_requests_total"));
    }

    @Test
    void worksWithoutEsWriterBeanInMysqlEdition() {
        when(writerProvider.getIfAvailable()).thenReturn(null);
        ResponseEntity<String> resp = controller("").metrics(loopback());
        assertEquals(HttpStatus.OK, resp.getStatusCode());
        assertFalse(resp.getBody().contains("audit_es_index_write_total"));
        assertTrue(resp.getBody().contains("audit_logs_received_total"));
    }
}
