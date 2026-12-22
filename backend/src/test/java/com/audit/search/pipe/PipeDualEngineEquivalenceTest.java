package com.audit.search.pipe;

import com.audit.query.AuditLogQuery;
import com.audit.search.SearchProperties;
import com.audit.service.LogService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/**
 * 双引擎等价对照测试：MySQL 侧返回 Integer/字符串，ES 侧返回 Double/同源字段，
 * 经 {PipeRows} 归一化与 {PipeEngine} 统一收尾后必须得到完全相同的行列表。
 *
 * <p>真实 ES 集群的端到端对照需设置 -Daudit.es.integration=true 并提供 ES 实例，
 * 默认环境无 ES 时由本测试覆盖协议层等价性，ES 侧 DSL 构造另由 EsQueryBuilderTest 覆盖。</p>
 */
@ExtendWith(MockitoExtension.class)
class PipeDualEngineEquivalenceTest {

    @Mock private LogService logService;

    @Test
    void scanRowsAreEqualAcrossEngines() {
        PipeModel.Query pipe = new PipeParser(4000, 8).parse(
                "search threatLevel>=4 | where sourceIp=203.0.113.77 | sort riskScore desc | head 2");
        List<Map<String, Object>> mysqlRaw = List.of(
                row("203.0.113.77", 4, 80), row("198.51.100.9", 5, 95));
        List<Map<String, Object>> esRaw = List.of(
                row("203.0.113.77", 4.0, 80.0), row("198.51.100.9", 5.0, 95.0));

        String text = "search threatLevel>=4 | where sourceIp=203.0.113.77 | sort riskScore desc | head 2";
        PipeModel.Result mysql = run("mysql", text, mysqlRaw, null);
        PipeModel.Result es = run("elasticsearch", text, esRaw, null);
        assertEquals(mysql.rows(), es.rows());
        assertEquals("198.51.100.9", es.rows().get(0).get("sourceIp"));
    }

    @Test
    void statsBucketsAreEqualAcrossEngines() {
        PipeModel.Query pipe = new PipeParser(4000, 8).parse(
                "search threatLevel>=4 | stats count by sourceIp | sort count desc | head 2");
        List<Map<String, Object>> buckets = List.of(
                Map.of("field", "203.0.113.77", "count", 7L, "metric", 0.0),
                Map.of("field", "198.51.100.9", "count", 3L, "metric", 0.0));

        String text = "search threatLevel>=4 | stats count by sourceIp | sort count desc | head 2";
        PipeModel.Result mysql = run("mysql", text, null, buckets);
        PipeModel.Result es = run("elasticsearch", text, null, buckets);
        assertEquals(mysql.rows(), es.rows());
        assertEquals("stats", es.mode());
    }

    private PipeModel.Result run(String engine, String pipeText,
                                 List<Map<String, Object>> scanRows, List<Map<String, Object>> aggRows) {
        SearchProperties props = new SearchProperties();
        props.setEngine(engine);
        PipeExecutor executor = mock(PipeExecutor.class);
        when(executor.engine()).thenReturn(engine);
        List<Map<String, Object>> canonical = scanRows == null ? List.of()
                : scanRows.stream().map(PipeRows::normalizeScan).toList();
        lenient().when(executor.scan(any(), any(), anyInt())).thenReturn(canonical);
        lenient().when(executor.aggregate(any(), any(), anyInt())).thenReturn(aggRows == null ? List.of() : aggRows);
        when(logService.toQuery(anyMap(), anyLong(), anyLong())).thenAnswer(inv -> {
            AuditLogQuery q = new AuditLogQuery();
            q.startTime = LocalDateTime.now().minusDays(1);
            q.endTime = LocalDateTime.now();
            return q;
        });
        return new PipeEngine(props, logService, List.of(executor)).execute(pipeText, Map.of());
    }

    private static Map<String, Object> row(String ip, Number level, Number risk) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("sourceIp", ip);
        m.put("threatLevel", level);
        m.put("riskScore", risk);
        return m;
    }
}
