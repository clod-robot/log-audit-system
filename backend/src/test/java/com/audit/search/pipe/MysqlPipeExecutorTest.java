package com.audit.search.pipe;

import com.audit.mapper.AuditLogMapper;
import com.audit.query.AuditLogQuery;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** MySQL 管道执行器：条件原样下推（值绑定、字段白名单），结果数值归一化。 */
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
}
