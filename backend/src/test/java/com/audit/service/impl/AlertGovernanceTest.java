package com.audit.service.impl;

import com.audit.analyze.response.ResponseOrchestrator;
import com.audit.soar.PlaybookEngine;
import com.audit.detection.AlertSuppressionService;
import com.audit.entity.AlertEvent;
import com.audit.incident.IncidentService;
import com.audit.mapper.AlertEventMapper;
import com.audit.notify.NotificationDispatcher;
import com.audit.query.AlertEventQuery;
import com.audit.security.DataScopeHelper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** R2 误报治理：告警真/误报反馈、治理总览（误报率/MTTD/MTTR）、规则误报率排行、数据范围 */
class AlertGovernanceTest {

    private AlertEventMapper mapper;
    private IncidentService incidentService;
    private AlertSuppressionService suppressionService;
    private DataScopeHelper scopeHelper;
    private AlertServiceImpl svc;

    @BeforeEach
    void setUp() {
        mapper = mock(AlertEventMapper.class);
        incidentService = mock(IncidentService.class);
        suppressionService = mock(AlertSuppressionService.class);
        scopeHelper = mock(DataScopeHelper.class);
        svc = new AlertServiceImpl(mapper, mock(NotificationDispatcher.class), mock(ResponseOrchestrator.class),
                scopeHelper, incidentService, suppressionService, mock(PlaybookEngine.class));
    }

    private static AlertEvent alert(int status) {
        AlertEvent a = new AlertEvent();
        a.setId(1L);
        a.setStatus(status);
        return a;
    }

    @Test
    void feedbackRejectsUnknownVerdict() {
        assertThrows(IllegalArgumentException.class, () -> svc.feedback(1L, "MAYBE", "alice", null));
        verifyNoInteractions(mapper);
    }

    @Test
    void feedbackReturnsFalseWhenAlertNotVisible() {
        when(mapper.searchByIdScoped(any(AlertEventQuery.class))).thenReturn(null);
        assertFalse(svc.feedback(1L, "TRUE_POSITIVE", "alice", null));
        verify(mapper, never()).updateById(any());
    }

    @Test
    void truePositiveRecordsFeedbackWithoutChangingStatus() {
        when(mapper.searchByIdScoped(any())).thenReturn(alert(1));
        assertTrue(svc.feedback(1L, "TRUE_POSITIVE", "alice", "确认攻击"));
        ArgumentCaptor<AlertEvent> cap = ArgumentCaptor.forClass(AlertEvent.class);
        verify(mapper).updateById(cap.capture());
        AlertEvent u = cap.getValue();
        assertEquals("TRUE_POSITIVE", u.getFeedback());
        assertEquals("alice", u.getFeedbackBy());
        assertNotNull(u.getFeedbackTime());
        assertNull(u.getStatus(), "真报不改处置状态");
    }

    @Test
    void falsePositiveOnPendingAlertAlsoIgnoresIt() {
        when(mapper.searchByIdScoped(any())).thenReturn(alert(0));
        assertTrue(svc.feedback(1L, "FALSE_POSITIVE", "alice", "扫描器误报"));
        ArgumentCaptor<AlertEvent> cap = ArgumentCaptor.forClass(AlertEvent.class);
        verify(mapper).updateById(cap.capture());
        AlertEvent u = cap.getValue();
        assertEquals("FALSE_POSITIVE", u.getFeedback());
        assertEquals(2, u.getStatus(), "未处置告警判误报应同步置为已忽略");
        assertEquals("alice", u.getHandleBy());
        assertEquals("扫描器误报", u.getHandleRemark());
    }

    @Test
    void falsePositiveOnClosedAlertKeepsClosedStatus() {
        when(mapper.searchByIdScoped(any())).thenReturn(alert(3));
        assertTrue(svc.feedback(1L, "FALSE_POSITIVE", "alice", null));
        ArgumentCaptor<AlertEvent> cap = ArgumentCaptor.forClass(AlertEvent.class);
        verify(mapper).updateById(cap.capture());
        assertNull(cap.getValue().getStatus(), "已闭环告警不改状态");
        assertEquals("FALSE_POSITIVE", cap.getValue().getFeedback());
    }

    @Test
    void feedbackRespectsDataScope() {
        when(scopeHelper.current()).thenReturn(new DataScopeHelper.Scope("SELF", "bob", null, false));
        when(mapper.searchByIdScoped(any())).thenReturn(alert(0));
        svc.feedback(1L, "TRUE_POSITIVE", "bob", null);
        ArgumentCaptor<AlertEventQuery> qc = ArgumentCaptor.forClass(AlertEventQuery.class);
        verify(mapper).searchByIdScoped(qc.capture());
        assertEquals("SELF", qc.getValue().scope.mode());
        assertEquals("bob", qc.getValue().scope.username());
        assertEquals(Long.valueOf(1L), qc.getValue().id);
    }

    @Test
    void overviewComputesFpRateAndJoinsIncidentMetrics() {
        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("total", 100L);
        stats.put("tp", 60L);
        stats.put("fp", 25L);
        stats.put("mttdSeconds", 12L);
        when(mapper.feedbackStats(any())).thenReturn(stats);
        when(incidentService.statistics(anyInt())).thenReturn(Map.<String, Object>of(
                "mttrSeconds", 900L, "open", 3L, "overdue", 1L));
        when(suppressionService.activeCount()).thenReturn(2);

        Map<String, Object> out = svc.governanceOverview(30);

        assertEquals(30, out.get("days"));
        assertEquals(100L, out.get("total"));
        assertEquals(60L, out.get("tp"));
        assertEquals(25L, out.get("fp"));
        assertEquals(15L, out.get("undecided"));
        assertEquals(25.0, out.get("fpRate"));
        assertEquals(12L, out.get("mttdSeconds"));
        assertEquals(900L, out.get("mttrSeconds"));
        assertEquals(3L, out.get("incidentsOpen"));
        assertEquals(1L, out.get("incidentsOverdue"));
        assertEquals(2, out.get("activeSuppressions"));

        ArgumentCaptor<AlertEventQuery> qc = ArgumentCaptor.forClass(AlertEventQuery.class);
        verify(mapper).feedbackStats(qc.capture());
        assertNotNull(qc.getValue().from);
        verify(incidentService).statistics(30);
    }

    @Test
    void overviewHandlesEmptyStatsAndNullDays() {
        when(mapper.feedbackStats(any())).thenReturn(null);
        when(incidentService.statistics(anyInt())).thenReturn(Map.<String, Object>of());
        Map<String, Object> out = svc.governanceOverview(null);
        assertEquals(30, out.get("days"));
        assertEquals(0L, out.get("total"));
        assertEquals(0.0, out.get("fpRate"));
        assertEquals(0L, out.get("mttrSeconds"));
    }

    @Test
    void rulesRankingAddsUndecidedAndFpRatePerRule() {
        Map<String, Object> r1 = new LinkedHashMap<>();
        r1.put("ruleId", 1L);
        r1.put("ruleName", "SSH 暴力破解");
        r1.put("total", 40L);
        r1.put("tp", 10L);
        r1.put("fp", 20L);
        when(mapper.ruleGovernance(any(), eq(5))).thenReturn(List.of(r1));

        List<Map<String, Object>> out = svc.governanceRules(7, 5);

        assertEquals(1, out.size());
        Map<String, Object> row = out.get(0);
        assertEquals("SSH 暴力破解", row.get("ruleName"));
        assertEquals(40L, row.get("total"));
        assertEquals(10L, row.get("undecided"));
        assertEquals(50.0, row.get("fpRate"));
        ArgumentCaptor<AlertEventQuery> qc = ArgumentCaptor.forClass(AlertEventQuery.class);
        verify(mapper).ruleGovernance(qc.capture(), eq(5));
        assertNotNull(qc.getValue().from);
        assertEquals(7, ((java.time.LocalDateTime) qc.getValue().from).toLocalDate()
                .until(java.time.LocalDate.now()).getDays());
    }

    @Test
    void rulesRankingHandlesNullRowsAndClampsLimit() {
        when(mapper.ruleGovernance(any(), anyInt())).thenReturn(null);
        assertTrue(svc.governanceRules(9999, 9999).isEmpty());
        verify(mapper).ruleGovernance(any(), eq(50));
    }
}
