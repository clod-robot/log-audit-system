package com.audit.search.pipe;

import com.audit.query.AuditLogQuery;
import com.audit.search.EsDocumentMapper;
import com.audit.search.SearchProperties;
import org.apache.http.entity.ContentType;
import org.apache.http.entity.StringEntity;
import org.elasticsearch.client.Request;
import org.elasticsearch.client.Response;
import org.elasticsearch.client.RestClient;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** ES 管道执行器：sort/top/head DSL 下推、stats 聚合桶预算与 truncated 标记。 */
@ExtendWith(MockitoExtension.class)
class EsPipeExecutorTest {

    @Mock
    private RestClient restClient;

    private final SearchProperties props = new SearchProperties();
    private final EsDocumentMapper docMapper = new EsDocumentMapper();
    private EsPipeExecutor executor;

    @BeforeEach
    void setUp() {
        props.setEngine("elasticsearch");
        props.setEsIndex("audit-log-fulltext");
        executor = new EsPipeExecutor(restClient, props, docMapper);
    }

    @Test
    void scanPushesSortAndSizeDown() throws Exception {
        stubResponse("{\"hits\":{\"hits\":[]}}");
        PipeModel.Query pipe = new PipeParser(4000, 8).parse(
                "search threatLevel>=4 | sort riskScore desc | head 2");

        executor.scan(new AuditLogQuery(), pipe, 1000);

        Map<String, Object> body = capturedBody();
        assertEquals(2, body.get("size"), "head N 应下推为 size=min(limit, head)");
        List<?> sort = (List<?>) body.get("sort");
        Map<?, ?> first = (Map<?, ?>) sort.get(0);
        Map<?, ?> opts = (Map<?, ?>) first.get("riskScore");
        assertNotNull(opts, "scan 排序应下推为白名单字段: " + body);
        assertEquals("desc", opts.get("order"));
        assertEquals("long", opts.get("unmapped_type"));
        Map<?, ?> tieBreak = (Map<?, ?>) sort.get(1);
        assertEquals("desc", ((Map<?, ?>) tieBreak.get("id")).get("order"));
    }

    @Test
    void scanTopByFieldSortsDescending() throws Exception {
        stubResponse("{\"hits\":{\"hits\":[]}}");
        PipeModel.Query pipe = new PipeParser(4000, 8).parse(
                "search threatLevel>=4 | top 3 by riskScore");

        executor.scan(new AuditLogQuery(), pipe, 3);

        Map<String, Object> body = capturedBody();
        assertEquals(3, body.get("size"));
        List<?> sort = (List<?>) body.get("sort");
        Map<?, ?> opts = (Map<?, ?>) ((Map<?, ?>) sort.get(0)).get("riskScore");
        assertEquals("desc", opts.get("order"));
    }

    @Test
    void aggregatePushesOrderAndTermsSizeDown() throws Exception {
        stubResponse("{\"aggregations\":{\"by_g0\":{\"buckets\":["
                + "{\"key\":\"1.1.1.1\",\"doc_count\":5},"
                + "{\"key\":\"2.2.2.2\",\"doc_count\":2}]}}}");
        PipeModel.Query pipe = new PipeParser(4000, 8).parse(
                "search threatLevel>=4 | stats count by sourceIp | sort count desc | head 3");

        List<Map<String, Object>> rows = executor.aggregate(new AuditLogQuery(), pipe, 1000);
        assertEquals(2, rows.size());
        assertEquals(5L, rows.get(0).get("count"));

        Map<String, Object> body = capturedBody();
        Map<?, ?> byG0 = (Map<?, ?>) ((Map<?, ?>) body.get("aggs")).get("by_g0");
        Map<?, ?> terms = (Map<?, ?>) byG0.get("terms");
        assertEquals("sourceIp", terms.get("field"));
        assertEquals(3, terms.get("size"));
        Map<?, ?> order = (Map<?, ?>) terms.get("order");
        assertEquals("desc", order.get("_count"), "sort count desc 应下推为 terms order _count desc");
    }

    @Test
    void aggregatePushesMetricOrderDown() throws Exception {
        stubResponse("{\"aggregations\":{\"by_g0\":{\"buckets\":["
                + "{\"key\":\"alice\",\"doc_count\":2,\"metric\":{\"value\":88.5}}]}}}");
        PipeModel.Query pipe = new PipeParser(4000, 8).parse(
                "search threatLevel>=4 | stats sum(riskScore) by userName | sort metric desc | head 4");

        List<Map<String, Object>> rows = executor.aggregate(new AuditLogQuery(), pipe, 4);
        assertEquals(1, rows.size());
        assertEquals(88.5, rows.get(0).get("metric"));

        Map<String, Object> body = capturedBody();
        Map<?, ?> byG0 = (Map<?, ?>) ((Map<?, ?>) body.get("aggs")).get("by_g0");
        Map<?, ?> terms = (Map<?, ?>) byG0.get("terms");
        assertEquals(4, terms.get("size"));
        Map<?, ?> order = (Map<?, ?>) terms.get("order");
        assertEquals("desc", order.get("metric"), "metric 排序应下推为 terms order metric");
        Map<?, ?> metricAgg = (Map<?, ?>) ((Map<?, ?>) byG0.get("aggs")).get("metric");
        assertNotNull(metricAgg);
    }

    @Test
    void aggregateTermsSizeIsBoundedByPerLevelAndRemainingBudget() throws Exception {
        executor.setBudget(2, 3, 100);
        stubResponse("{\"aggregations\":{\"by_g0\":{\"buckets\":["
                + "{\"key\":\"a\",\"doc_count\":3,\"by_g1\":{\"buckets\":["
                + "{\"key\":\"x\",\"doc_count\":2},{\"key\":\"y\",\"doc_count\":1}]}},"
                + "{\"key\":\"b\",\"doc_count\":2,\"by_g1\":{\"buckets\":["
                + "{\"key\":\"z\",\"doc_count\":2}]}}]}}}");
        PipeModel.Query pipe = new PipeParser(4000, 8).parse(
                "search threatLevel>=4 | stats count by sourceIp,userName");

        List<Map<String, Object>> rows = executor.aggregate(new AuditLogQuery(), pipe, 5);

        Map<String, Object> body = capturedBody();
        Map<?, ?> byG0 = (Map<?, ?>) ((Map<?, ?>) body.get("aggs")).get("by_g0");
        Map<?, ?> outerTerms = (Map<?, ?>) byG0.get("terms");
        Map<?, ?> innerTerms = (Map<?, ?>) ((Map<?, ?>) ((Map<?, ?>) byG0.get("aggs")).get("by_g1")).get("terms");
        assertEquals(2, outerTerms.get("size"), "每级 terms size 受每级上限约束");
        assertEquals(1, innerTerms.get("size"), "内层 terms size 应按剩余预算递减");
        assertEquals("a|x", rows.get(0).get("field"));
        assertTrue(assertInstanceOf(PipeRows.RowList.class, rows).truncated(),
                "预算受限应标记 truncated");
    }

    @Test
    void aggregateGatherStopsAtMaxBucketsAndMarksTruncated() throws Exception {
        executor.setBudget(100, 2, 5);
        stubResponse("{\"aggregations\":{\"by_g0\":{\"buckets\":["
                + "{\"key\":\"a\",\"doc_count\":3},{\"key\":\"b\",\"doc_count\":2},{\"key\":\"c\",\"doc_count\":1}]}}}");
        PipeModel.Query pipe = new PipeParser(4000, 8).parse(
                "search threatLevel>=4 | stats count by sourceIp");

        List<Map<String, Object>> rows = executor.aggregate(new AuditLogQuery(), pipe, 10);

        assertEquals(2, rows.size(), "超过 maxBuckets 后应停止收集");
        assertTrue(assertInstanceOf(PipeRows.RowList.class, rows).truncated());
        Map<String, Object> body = capturedBody();
        Map<?, ?> terms = (Map<?, ?>) ((Map<?, ?>) ((Map<?, ?>) body.get("aggs")).get("by_g0")).get("terms");
        assertEquals(2, terms.get("size"), "terms size 不应超过剩余全局预算");
    }

    private void stubResponse(String json) throws Exception {
        Response response = mock(Response.class);
        when(response.getEntity()).thenReturn(new StringEntity(json, ContentType.APPLICATION_JSON));
        when(restClient.performRequest(any(Request.class))).thenReturn(response);
    }

    private Map<String, Object> capturedBody() throws Exception {
        ArgumentCaptor<Request> captor = ArgumentCaptor.forClass(Request.class);
        verify(restClient).performRequest(captor.capture());
        byte[] bytes = captor.getValue().getEntity().getContent().readAllBytes();
        return docMapper.readMap(new String(bytes, StandardCharsets.UTF_8));
    }
}
