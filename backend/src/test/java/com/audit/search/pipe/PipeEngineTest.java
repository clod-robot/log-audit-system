package com.audit.search.pipe;

import com.audit.query.AuditLogQuery;
import com.audit.search.SearchProperties;
import com.audit.service.LogService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** 管道编排：sort/top/head 在双引擎之上统一执行，时间范围与扫描行数有硬上限。 */
@ExtendWith(MockitoExtension.class)
class PipeEngineTest {

    @Mock
    private LogService logService;
    @Mock
    private PipeExecutor executor;

    private SearchProperties props;
    private PipeEngine engine;

    @BeforeEach
    void setUp() {
        props = new SearchProperties();
        props.setEngine("mysql");
        props.setPipeMaxRows(2);
        lenient().when(executor.engine()).thenReturn("mysql");
        engine = new PipeEngine(props, logService, List.of(executor));
        baseQuery(null, null);
    }

    private void baseQuery(LocalDateTime start, LocalDateTime end) {
        when(logService.toQuery(anyMap(), anyLong(), anyLong())).thenAnswer(inv -> {
            AuditLogQuery q = new AuditLogQuery();
            q.startTime = start;
            q.endTime = end;
            return q;
        });
    }

    @Test
    void statsSortHeadReturnsTopBucket() {
        when(executor.aggregate(any(), any(), anyInt())).thenReturn(List.of(
                Map.of("field", "1.1.1.1", "count", 2L),
                Map.of("field", "2.2.2.2", "count", 5L)));
        PipeModel.Result r = engine.execute(
                "search threatLevel=4 | stats count by sourceIp | sort count desc | head 1", Map.of());
        assertEquals("stats", r.mode());
        assertEquals(1, r.rows().size());
        assertEquals("2.2.2.2", r.rows().get(0).get("field"));
        assertTrue(r.truncated());
    }

    @Test
    void topByCountEqualsSortDescThenHead() {
        when(executor.aggregate(any(), any(), anyInt())).thenReturn(List.of(
                Map.of("field", "a", "count", 1L),
                Map.of("field", "b", "count", 9L)));
        PipeModel.Result r = engine.execute("search threatLevel=4 | stats count by userName | top 1 by count", Map.of());
        assertEquals("b", r.rows().get(0).get("field"));
    }

    @Test
    void headIsCappedByMaxRows() {
        when(executor.scan(any(), any(), anyInt())).thenReturn(List.of(
                Map.of("id", 1), Map.of("id", 2)));
        PipeModel.Result r = engine.execute("search threatLevel=4 | head 1000", Map.of());
        assertEquals("rows", r.mode());
        assertEquals(2, r.rows().size());
        assertTrue(r.truncated());
        verify(executor).scan(any(), any(), eq(2));
    }

    @Test
    void rejectsTimeRangeBeyondConfiguredDays() {
        baseQuery(LocalDateTime.now().minusDays(200), LocalDateTime.now());
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> engine.execute("search threatLevel=4", Map.of()));
        assertTrue(e.getMessage().contains("90"));
    }

    @Test
    void defaultsMissingTimeRangeToConfiguredWindow() {
        when(executor.scan(any(), any(), anyInt())).thenReturn(List.of());
        PipeModel.Result r = engine.execute("search threatLevel=4", Map.of());
        assertEquals(0, r.rows().size());
        verify(executor).scan(any(), any(), anyInt());
    }

    @Test
    void topAndHeadLimitsArePushedToExecutor() {
        when(executor.aggregate(any(), any(), anyInt())).thenReturn(List.of(
                Map.of("field", "a", "count", 1L), Map.of("field", "b", "count", 9L)));
        // cap=2，top=1，head=3 -> 下推 limit = min(2, 1, 3) = 1
        engine.execute("search threatLevel=4 | stats count by userName | top 1 by count | head 3", Map.of());
        verify(executor).aggregate(any(), any(), eq(1));
    }

    @Test
    void propagatesExecutorTruncatedFlag() {
        PipeRows.RowList rows = new PipeRows.RowList();
        rows.add(Map.of("field", "a", "count", 1L));
        rows.markTruncated();
        when(executor.aggregate(any(), any(), anyInt())).thenReturn(rows);
        PipeModel.Result r = engine.execute("search threatLevel=4 | stats count by sourceIp", Map.of());
        assertTrue(r.truncated(), "ES 聚合桶预算超限的 truncated 标记应透传到 Result");
    }
}
