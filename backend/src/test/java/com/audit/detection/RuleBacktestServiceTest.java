package com.audit.detection;

import com.audit.entity.AuditLog;
import com.audit.entity.SecurityRule;
import com.audit.mapper.SecurityRuleMapper;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

/** 规则回测（dry-run）：simple / threshold / correlation / aggregate 语义、样本、参数校验、只读无副作用 */
class RuleBacktestServiceTest {

    private static AuditLog log(long id, String time, String src, String dst, String user, String cat, String raw) {
        AuditLog l = new AuditLog();
        l.setId(id);
        l.setEventId("E" + id);
        l.setLogTime(LocalDateTime.parse(time));
        l.setSourceIp(src);
        l.setDestIp(dst);
        l.setUserName(user);
        l.setEventCategory(cat);
        l.setHostName("host-" + id);
        l.setRawMessage(raw);
        return l;
    }

    private static BacktestLogSource source(List<AuditLog> logs) {
        return new BacktestLogSource() {
            @Override
            public String engineName() {
                return "fake";
            }

            @Override
            public long scan(LocalDateTime start, LocalDateTime end, int maxScan, int batchSize,
                             Consumer<List<AuditLog>> consumer) {
                List<AuditLog> batch = new ArrayList<>();
                long scanned = 0;
                for (AuditLog l : logs) {
                    if (scanned >= maxScan) break;
                    batch.add(l);
                    scanned++;
                    if (batch.size() >= Math.max(1, batchSize)) {
                        consumer.accept(new ArrayList<>(batch));
                        batch.clear();
                    }
                }
                if (!batch.isEmpty()) consumer.accept(batch);
                return scanned;
            }
        };
    }

    private static RuleBacktestService svc(BacktestLogSource src, SecurityRuleMapper ruleMapper) {
        RuleBacktestService s = new RuleBacktestService(src, ruleMapper);
        ReflectionTestUtils.setField(s, "defaultMaxScan", 200000);
        ReflectionTestUtils.setField(s, "defaultBatchSize", 1000);
        ReflectionTestUtils.setField(s, "maxRangeDays", 31);
        ReflectionTestUtils.setField(s, "dedupWindowSeconds", 300);
        return s;
    }

    @Test
    void simpleRuleCountsMatchesAndReturnsBoundedSamples() {
        List<AuditLog> logs = List.of(
                log(1, "2026-12-01T10:00:00", "10.0.0.1", "10.0.0.9", "bob", "login", "Failed password for admin"),
                log(2, "2026-12-01T10:01:00", "10.0.0.1", "10.0.0.9", "bob", "login", "Accepted password for bob"),
                log(3, "2026-12-01T10:02:00", "10.0.0.2", "10.0.0.9", "eve", "login", "FAILED PASSWORD for root"));
        SecurityRuleMapper mapper = mock(SecurityRuleMapper.class);
        RuleBacktestService s = svc(source(logs), mapper);

        Map<String, Object> out = s.backtest(Map.of(
                "conditionExpr", "(?i)failed password",
                "ruleType", "simple",
                "startTime", "2026-12-01 00:00:00",
                "endTime", "2026-12-02 00:00:00",
                "sampleLimit", 1));

        assertEquals(true, out.get("dryRun"));
        assertEquals("fake", out.get("engine"));
        assertEquals(3L, out.get("scanned"));
        assertEquals(false, out.get("truncated"));
        assertEquals(2L, out.get("matchedLogs"));
        assertEquals(2L, out.get("triggered"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> samples = (List<Map<String, Object>>) out.get("samples");
        assertEquals(1, samples.size(), "sampleLimit 生效");
        assertEquals("bob", samples.get(0).get("userName"));
        verifyNoInteractions(mapper);
    }

    @Test
    void loadsRuleFromDatabaseWhenRuleIdProvided() {
        AuditLog log = log(1, "2026-12-01T10:00:00", "10.0.0.1", "10.0.0.9", "bob", "login", "x mimikatz y");
        SecurityRuleMapper mapper = mock(SecurityRuleMapper.class);
        SecurityRule rule = new SecurityRule();
        rule.setId(7L);
        rule.setRuleCode("R-7");
        rule.setRuleName("Mimikatz");
        rule.setRuleType("simple");
        rule.setConditionExpr("mimikatz");
        when(mapper.selectById(7L)).thenReturn(rule);
        RuleBacktestService s = svc(source(List.of(log)), mapper);

        Map<String, Object> out = s.backtest(Map.of("ruleId", 7,
                "startTime", "2026-12-01 00:00:00", "endTime", "2026-12-02 00:00:00"));
        assertEquals("R-7", out.get("ruleCode"));
        assertEquals("Mimikatz", out.get("ruleName"));
        assertEquals(1L, out.get("triggered"));
    }

    @Test
    void thresholdRuleTriggersOnWindowAndHonorsDedupWindow() {
        // t0: 3 次失败(阈值3) 触发一次；之后 1 分钟内再失败仍受 300s 去重抑制；6 分钟后重新累计
        List<AuditLog> logs = List.of(
                log(1, "2026-12-01T10:00:00", "1.1.1.1", null, "bob", "login", "auth failed"),
                log(2, "2026-12-01T10:00:10", "1.1.1.1", null, "bob", "login", "auth failed"),
                log(3, "2026-12-01T10:00:20", "1.1.1.1", null, "bob", "login", "auth failed"),
                log(4, "2026-12-01T10:00:30", "1.1.1.1", null, "bob", "login", "auth failed"),
                log(5, "2026-12-01T10:00:40", "1.1.1.1", null, "bob", "login", "ok"),
                log(6, "2026-12-01T10:06:00", "1.1.1.1", null, "bob", "login", "auth failed"),
                log(7, "2026-12-01T10:06:10", "1.1.1.1", null, "bob", "login", "auth failed"),
                log(8, "2026-12-01T10:06:20", "1.1.1.1", null, "bob", "login", "auth failed"),
                log(9, "2026-12-01T10:06:30", "1.1.1.1", null, "alice", "login", "auth failed"));
        RuleBacktestService s = svc(source(logs), mock(SecurityRuleMapper.class));

        Map<String, Object> out = s.backtest(Map.of(
                "conditionExpr", "auth failed",
                "ruleType", "threshold",
                "threshold", 3,
                "timeWindow", 300,
                "startTime", "2026-12-01 00:00:00",
                "endTime", "2026-12-02 00:00:00"));

        assertEquals(8L, out.get("matchedLogs"), "ok 日志不满足条件");
        assertEquals(2L, out.get("triggered"), "10:00 组一次 + 10:06 组一次(alice 仅 1 次不触发)");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> samples = (List<Map<String, Object>>) out.get("samples");
        assertEquals(2, samples.size());
    }

    @Test
    void correlationCountsDistinctEventCategoriesPerUserInWindow() {
        List<AuditLog> logs = List.of(
                log(1, "2026-12-01T10:00:00", "1.1.1.1", null, "bob", "login", "a"),
                log(2, "2026-12-01T10:00:05", "1.1.1.1", null, "bob", "login", "b"),
                log(3, "2026-12-01T10:00:10", "1.1.1.1", null, "bob", "sudo", "c"),
                log(4, "2026-12-01T10:00:15", "1.1.1.1", null, "alice", "login", "d"),
                log(5, "2026-12-01T10:00:20", "1.1.1.1", null, "alice", "login", "e"));
        RuleBacktestService s = svc(source(logs), mock(SecurityRuleMapper.class));

        Map<String, Object> out = s.backtest(Map.of(
                "ruleType", "correlation",
                "conditionExpr", ".",
                "threshold", 2,
                "timeWindow", 60,
                "startTime", "2026-12-01 00:00:00",
                "endTime", "2026-12-02 00:00:00"));

        assertEquals(5L, out.get("matchedLogs"));
        assertEquals(1L, out.get("triggered"), "仅 bob 在窗口内出现两类事件（login+sudo），alice 只有 login");
    }

    @Test
    void aggregateCountsDistinctDestIpsPerSourceInWindow() {
        List<AuditLog> logs = List.of(
                log(1, "2026-12-01T10:00:00", "1.1.1.1", "2.2.2.1", "bob", "net", "x"),
                log(2, "2026-12-01T10:00:01", "1.1.1.1", "2.2.2.2", "bob", "net", "x"),
                log(3, "2026-12-01T10:00:02", "1.1.1.1", "2.2.2.3", "bob", "net", "x"),
                log(4, "2026-12-01T10:00:03", "1.1.1.1", "2.2.2.3", "bob", "net", "x"),
                log(5, "2026-12-01T10:00:04", "3.3.3.3", "2.2.2.9", "eve", "net", "x"),
                log(6, "2026-12-01T10:00:05", "3.3.3.3", "2.2.2.9", "eve", "net", "x"));
        RuleBacktestService s = svc(source(logs), mock(SecurityRuleMapper.class));

        Map<String, Object> out = s.backtest(Map.of(
                "conditionExpr", "x",
                "ruleType", "aggregate",
                "threshold", 3,
                "timeWindow", 60,
                "startTime", "2026-12-01 00:00:00",
                "endTime", "2026-12-02 00:00:00"));

        assertEquals(1L, out.get("triggered"), "1.1.1.1 访问 3 个不同目的IP触发；3.3.3.3 去重后仅 1 个");
    }

    @Test
    void validatesInputsAndRangeBeforeScanning() {
        BacktestLogSource src = mock(BacktestLogSource.class);
        RuleBacktestService s = svc(src, mock(SecurityRuleMapper.class));
        Map<String, Object> base = Map.of(
                "conditionExpr", "x",
                "startTime", "2026-12-01 00:00:00",
                "endTime", "2026-12-02 00:00:00");

        assertTrue(assertThrows(IllegalArgumentException.class,
                () -> s.backtest(Map.of("startTime", "2026-12-01 00:00:00", "endTime", "2026-12-02 00:00:00")))
                .getMessage().contains("conditionExpr"));

        assertThrows(IllegalArgumentException.class, () -> s.backtest(Map.of(
                "conditionExpr", "x", "startTime", "2026-12-01 00:00:00", "endTime", "2026-12-01 00:00:00")));

        assertTrue(assertThrows(IllegalArgumentException.class, () -> s.backtest(Map.of(
                "conditionExpr", "x", "startTime", "2026-01-01 00:00:00", "endTime", "2026-03-01 00:00:00")))
                .getMessage().contains("31"));

        assertTrue(assertThrows(IllegalArgumentException.class, () -> s.backtest(Map.of(
                "conditionExpr", "(unclosed", "startTime", "2026-12-01 00:00:00", "endTime", "2026-12-02 00:00:00")))
                .getMessage().contains("正则"));

        assertThrows(IllegalArgumentException.class, () -> s.backtest(Map.of(
                "conditionExpr", "x", "ruleType", "weird",
                "startTime", "2026-12-01 00:00:00", "endTime", "2026-12-02 00:00:00")));

        assertTrue(assertThrows(IllegalArgumentException.class, () -> s.backtest(Map.of(
                "ruleId", 99, "startTime", "2026-12-01 00:00:00", "endTime", "2026-12-02 00:00:00")))
                .getMessage().contains("规则不存在"));
        verifyNoInteractions(src);
        assertFalse(base.isEmpty());

        // endTime 缺省为当前时间（此时才真正触发扫描）
        String recent = java.time.LocalDateTime.now().minusHours(1)
                .format(java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
        assertNotNull(s.backtest(Map.of("conditionExpr", "x", "startTime", recent)));
    }

    @Test
    void maxScanTruncatesAndMarksTruncated() {
        List<AuditLog> logs = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            logs.add(log(i + 1, "2026-12-01T10:00:0" + i, "1.1.1.1", null, "bob", "login", "hit"));
        }
        RuleBacktestService s = svc(source(logs), mock(SecurityRuleMapper.class));
        Map<String, Object> out = s.backtest(Map.of(
                "conditionExpr", "hit",
                "startTime", "2026-12-01 00:00:00",
                "endTime", "2026-12-02 00:00:00",
                "maxScan", 5));
        assertEquals(5L, out.get("scanned"));
        assertEquals(true, out.get("truncated"));
        assertEquals(5L, out.get("triggered"));
    }

    // ==================== G4 数据范围 ====================

    @Test
    void selfScopeOnlyEvaluatesOwnLogs() {
        List<AuditLog> logs = List.of(
                log(1, "2026-12-01T10:00:00", "10.0.0.1", "10.0.0.9", "bob", "login", "Failed password for admin"),
                log(2, "2026-12-01T10:01:00", "10.0.0.2", "10.0.0.9", "alice", "login", "Failed password for root"));
        RuleBacktestService s = svc(source(logs), mock(SecurityRuleMapper.class));
        com.audit.security.DataScopeHelper helper = mock(com.audit.security.DataScopeHelper.class);
        when(helper.current()).thenReturn(new com.audit.security.DataScopeHelper.Scope("SELF", "bob", null, false));
        ReflectionTestUtils.setField(s, "dataScopeHelper", helper);

        Map<String, Object> out = s.backtest(Map.of(
                "conditionExpr", "(?i)failed password",
                "startTime", "2026-12-01 00:00:00",
                "endTime", "2026-12-02 00:00:00"));
        assertEquals(1L, out.get("matchedLogs"), "SELF 只看到 bob 自己的日志");
        assertEquals("SELF", out.get("scope"));
    }

    @Test
    void nodeScopeDeniedByDefaultBecauseLogsHaveNoNodeColumn() {
        List<AuditLog> logs = List.of(
                log(1, "2026-12-01T10:00:00", "10.0.0.1", "10.0.0.9", "bob", "login", "Failed password"));
        RuleBacktestService s = svc(source(logs), mock(SecurityRuleMapper.class));
        com.audit.security.DataScopeHelper helper = mock(com.audit.security.DataScopeHelper.class);
        when(helper.current()).thenReturn(new com.audit.security.DataScopeHelper.Scope("NODE", "u", "N1", false));
        ReflectionTestUtils.setField(s, "dataScopeHelper", helper);

        Map<String, Object> out = s.backtest(Map.of(
                "conditionExpr", "(?i)failed password",
                "startTime", "2026-12-01 00:00:00",
                "endTime", "2026-12-02 00:00:00"));
        assertEquals(0L, out.get("matchedLogs"));
        assertEquals(0L, out.get("scanned"));
    }
}
