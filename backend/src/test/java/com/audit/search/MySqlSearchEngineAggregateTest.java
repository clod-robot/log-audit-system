package com.audit.search;

import com.audit.mapper.AuditLogMapper;
import com.audit.query.AuditLogQuery;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

/** R1 版本A（MySQL）字段聚合：结果映射、白名单校验、条数截断 */
class MySqlSearchEngineAggregateTest {

    private static Map<String, Object> row(Object val, Object cnt) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("val", val);
        m.put("cnt", cnt);
        return m;
    }

    @Test
    void mapsMapperRowsToUnifiedBucketShape() {
        AuditLogMapper mapper = mock(AuditLogMapper.class);
        AuditLogQuery q = new AuditLogQuery();
        when(mapper.aggregateByField(eq(q), eq("sourceIp"), anyInt()))
                .thenReturn(List.of(row("10.0.0.1", 12L), row("10.0.0.2", 3)));

        Map<String, Object> out = new MySqlSearchEngine(mapper).aggregate(q, "sourceIp", 10);

        assertEquals("sourceIp", out.get("field"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> buckets = (List<Map<String, Object>>) out.get("buckets");
        assertEquals(2, buckets.size());
        assertEquals("10.0.0.1", buckets.get(0).get("value"));
        assertEquals(12L, buckets.get(0).get("count"));
        assertEquals(3L, buckets.get(1).get("count"));
    }

    @Test
    void rejectsUnknownFieldAndClampsSizeBeforeQuerying() {
        AuditLogMapper mapper = mock(AuditLogMapper.class);
        MySqlSearchEngine engine = new MySqlSearchEngine(mapper);
        assertThrows(IllegalArgumentException.class, () -> engine.aggregate(new AuditLogQuery(), "rawMessage", 10));
        verifyNoInteractions(mapper);

        when(mapper.aggregateByField(any(), eq("logType"), anyInt())).thenReturn(List.of());
        engine.aggregate(new AuditLogQuery(), "logType", 999);
        verify(mapper).aggregateByField(any(), eq("logType"), eq(50));
    }
}
