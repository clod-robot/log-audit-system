package com.audit.search.pipe;

import com.audit.mapper.AuditLogMapper;
import com.audit.query.AuditLogQuery;
import org.apache.ibatis.builder.xml.XMLMapperBuilder;
import org.apache.ibatis.mapping.BoundSql;
import org.apache.ibatis.mapping.MappedStatement;
import org.apache.ibatis.session.Configuration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** MySQL 管道执行器：条件原样下推（值绑定、字段白名单），sort/top/head 下推，结果数值归一化。 */
@ExtendWith(MockitoExtension.class)
class MysqlPipeExecutorTest {

    @Mock
    private AuditLogMapper mapper;

    @Test
    void pushesConditionsDownAndNormalizesNumbers() {
        MysqlPipeExecutor executor = new MysqlPipeExecutor(mapper);
        AuditLogQuery base = new AuditLogQuery();
        PipeModel.Query pipe = new PipeParser(4000, 8).parse(
                "search sourceIp=203.0.113.77 | where threatLevel>=4 | head 5");
        when(mapper.pipeScan(eq(base), anyList(), eq(5))).thenReturn(List.of(
                Map.of("sourceIp", "203.0.113.77", "threatLevel", 4)));

        List<Map<String, Object>> rows = executor.scan(base, pipe, 5);
        assertEquals(1, rows.size());
        assertEquals(4.0, rows.get(0).get("threatLevel"));

        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<PipeModel.Condition>> captor = ArgumentCaptor.forClass(List.class);
        verify(mapper).pipeScan(eq(base), captor.capture(), eq(5));
        assertEquals(2, captor.getValue().size());
        assertEquals(new PipeModel.Condition("sourceIp", "eq", "203.0.113.77"), captor.getValue().get(0));
        assertEquals(new PipeModel.Condition("threatLevel", "gte", "4"), captor.getValue().get(1));
    }

    @Test
    void pushesSortAndHeadLimitDownForScan() {
        MysqlPipeExecutor executor = new MysqlPipeExecutor(mapper);
        AuditLogQuery base = new AuditLogQuery();
        PipeModel.Query pipe = new PipeParser(4000, 8).parse(
                "search threatLevel>=4 | sort riskScore desc | head 2");
        when(mapper.pipeScan(eq(base), anyList(), eq(2))).thenReturn(List.of(
                Map.of("sourceIp", "198.51.100.9", "riskScore", 95)));

        executor.scan(base, pipe, 1000);

        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<PipeModel.Condition>> captor = ArgumentCaptor.forClass(List.class);
        verify(mapper).pipeScan(eq(base), captor.capture(), eq(2));
        PipeFilterList filters = assertInstanceOf(PipeFilterList.class, captor.getValue());
        assertEquals("riskScore", filters.getSortField());
        assertTrue(filters.isSortDesc());
    }

    @Test
    void pushesAggregateSortAndHeadLimitDown() {
        MysqlPipeExecutor executor = new MysqlPipeExecutor(mapper);
        AuditLogQuery base = new AuditLogQuery();
        PipeModel.Query pipe = new PipeParser(4000, 8).parse(
                "search threatLevel>=4 | stats count by sourceIp | sort count desc | head 3");
        when(mapper.pipeAggregate(eq(base), anyList(), eq(List.of("sourceIp")), eq("count"), isNull(), eq(3)))
                .thenReturn(List.of(Map.of("val", "1.1.1.1", "cnt", 5L, "metric", 0.0)));

        List<Map<String, Object>> rows = executor.aggregate(base, pipe, 1000);
        assertEquals(1, rows.size());
        assertEquals(5L, rows.get(0).get("count"));

        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<PipeModel.Condition>> captor = ArgumentCaptor.forClass(List.class);
        verify(mapper).pipeAggregate(eq(base), captor.capture(), eq(List.of("sourceIp")), eq("count"), isNull(), eq(3));
        PipeFilterList filters = assertInstanceOf(PipeFilterList.class, captor.getValue());
        assertEquals("count", filters.getSortField());
        assertTrue(filters.isSortDesc());
    }

    @Test
    void mapperXmlAppliesWhitelistedOrderByAndLimitForScan() throws Exception {
        MappedStatement ms = statement("pipeScan");
        Map<String, Object> params = baseParams(new PipeFilterList(
                List.of(new PipeModel.Condition("threatLevel", "gte", "4")), "riskScore", true), 2);

        BoundSql bound = ms.getBoundSql(params);
        String sql = normalize(bound.getSql());
        assertTrue(sql.matches(".*ORDER BY risk_score DESC\\s*,\\s*id DESC.*"),
                "应下推白名单列排序: " + sql);
        assertTrue(sql.contains("LIMIT ?"), "应下推 LIMIT 参数: " + sql);
        assertTrue(bound.getParameterMappings().stream().anyMatch(m -> "limit".equals(m.getProperty())));
    }

    @Test
    void mapperXmlAppliesAggregateAliasOrderByAndLimit() throws Exception {
        MappedStatement ms = statement("pipeAggregate");
        Map<String, Object> params = baseParams(new PipeFilterList(
                List.of(new PipeModel.Condition("threatLevel", "gte", "4")), "count", true), 3);
        params.put("groups", List.of("sourceIp"));
        params.put("func", "count");
        params.put("aggField", null);

        BoundSql bound = ms.getBoundSql(params);
        String sql = normalize(bound.getSql());
        assertTrue(sql.contains("ORDER BY cnt DESC"), "stats 排序应映射到聚合列别名: " + sql);
        assertTrue(sql.contains("LIMIT ?"), "stats 应下推 LIMIT: " + sql);
    }

    @Test
    void mapperXmlDefaultsToLogTimeWhenNoSortPushed() throws Exception {
        MappedStatement ms = statement("pipeScan");
        Map<String, Object> params = baseParams(new PipeFilterList(
                List.of(new PipeModel.Condition("threatLevel", "gte", "4")), null, true), 10);

        String sql = normalize(ms.getBoundSql(params).getSql());
        assertTrue(sql.matches(".*ORDER BY log_time DESC\\s*,\\s*id DESC.*"), sql);
    }

    private Map<String, Object> baseParams(PipeFilterList filters, int limit) {
        AuditLogQuery q = new AuditLogQuery();
        q.startTime = LocalDateTime.now().minusDays(1);
        q.endTime = LocalDateTime.now();
        Map<String, Object> params = new HashMap<>();
        params.put("q", q);
        params.put("filters", filters);
        params.put("limit", limit);
        return params;
    }

    private static String normalize(String sql) {
        return sql.replaceAll("\\s+", " ").trim();
    }

    private static MappedStatement statement(String id) throws Exception {
        Configuration configuration = new Configuration();
        try (InputStream in = Files.newInputStream(Path.of("src/main/resources/mapper/AuditLogMapper.xml"))) {
            new XMLMapperBuilder(in, configuration, "mapper/AuditLogMapper.xml",
                    configuration.getSqlFragments()).parse();
        }
        return configuration.getMappedStatement("com.audit.mapper.AuditLogMapper." + id);
    }
}
