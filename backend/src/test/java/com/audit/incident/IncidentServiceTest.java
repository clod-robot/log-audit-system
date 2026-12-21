package com.audit.incident;

import com.audit.entity.AlertEvent;
import com.audit.entity.Incident;
import com.audit.entity.IncidentTimeline;
import com.audit.entity.SecurityRule;
import com.audit.mapper.AlertEventMapper;
import com.audit.mapper.IncidentMapper;
import com.audit.mapper.IncidentTimelineMapper;
import com.audit.mapper.SecurityRuleMapper;
import com.audit.query.IncidentQuery;
import com.audit.security.DataScopeHelper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** R2 事件中心：告警归并、状态机、责任人、SLA、时间线、统计 */
class IncidentServiceTest {

    private IncidentMapper incidentMapper;
    private IncidentTimelineMapper timelineMapper;
    private SecurityRuleMapper ruleMapper;
    private AlertEventMapper alertMapper;
    private DataScopeHelper scopeHelper;
    private IncidentService svc;

    @BeforeEach
    void setUp() {
        incidentMapper = mock(IncidentMapper.class);
        timelineMapper = mock(IncidentTimelineMapper.class);
        ruleMapper = mock(SecurityRuleMapper.class);
        alertMapper = mock(AlertEventMapper.class);
        scopeHelper = mock(DataScopeHelper.class);
        svc = new IncidentService(incidentMapper, timelineMapper, ruleMapper, alertMapper, scopeHelper);
        ReflectionTestUtils.setField(svc, "enabled", true);
        ReflectionTestUtils.setField(svc, "mergeWindowMinutes", 60);
        ReflectionTestUtils.setField(svc, "slaHours", "1:4,2:8,3:24,4:48,5:72");
    }

    private static AlertEvent alert(long id, String type, int level, String src, String user, String asset, Long ruleId) {
        AlertEvent a = new AlertEvent();
        a.setId(id);
        a.setEventId("E" + id);
        a.setAlertTitle("标题-" + id);
        a.setAlertType(type);
        a.setThreatLevel(level);
        a.setSourceIp(src);
        a.setUserName(user);
        a.setAssetName(asset);
        a.setRuleId(ruleId);
        a.setEventTime(LocalDateTime.now());
        a.setStatus(0);
        return a;
    }

    private void assignIdOnInsert(long id) {
        doAnswer(inv -> {
            Incident inc = inv.getArgument(0);
            inc.setId(id);
            return 1;
        }).when(incidentMapper).insert(any(Incident.class));
    }

    private void scopeReturns(Incident inc) {
        when(incidentMapper.searchByIdScoped(any(IncidentQuery.class))).thenReturn(inc);
    }

    private static Incident incident(long id, String status) {
        Incident inc = new Incident();
        inc.setId(id);
        inc.setIncidentNo("INC-20261221-ABC123");
        inc.setTitle("测试事件");
        inc.setStatus(status);
        inc.setSeverity(3);
        inc.setSourceIp("1.1.1.1");
        inc.setUserName("bob");
        inc.setAlertCount(1);
        return inc;
    }

    // ==================== 归并 ====================

    @Test
    void firstAlertCreatesIncidentWithSlaTimelineAndLink() {
        when(ruleMapper.selectById(5L)).thenReturn(null);
        when(incidentMapper.findMergeCandidate(any(), any(), any(), eq(true), eq("暴力破解"), isNull(), any())).thenReturn(null);
        assignIdOnInsert(900L);

        Incident inc = svc.onAlert(alert(101L, "暴力破解", 4, "1.1.1.1", "bob", "host-1", 5L));

        assertNotNull(inc);
        assertNull(inc.getAttackTactic());
        assertEquals("NEW", inc.getStatus());
        assertEquals(4, inc.getSeverity());
        assertEquals(1, inc.getAlertCount());
        assertTrue(inc.getIncidentNo().matches("INC-\\d{8}-[0-9A-F]{6}"), inc.getIncidentNo());
        // 严重度 4 → SLA 48 小时
        assertTrue(inc.getSlaDueTime().isAfter(LocalDateTime.now().plusHours(47)));
        assertTrue(inc.getSlaDueTime().isBefore(LocalDateTime.now().plusHours(49)));
        verify(incidentMapper).insert(inc);
        verify(alertMapper).updateById(argThat((AlertEvent a) -> Long.valueOf(101L).equals(a.getId())
                && Long.valueOf(900L).equals(a.getIncidentId())));
        ArgumentCaptor<IncidentTimeline> tl = ArgumentCaptor.forClass(IncidentTimeline.class);
        verify(timelineMapper).insert(tl.capture());
        assertEquals(IncidentTimeline.TYPE_ALERT, tl.getValue().getItemType());
        assertEquals(Long.valueOf(900L), tl.getValue().getIncidentId());
        assertEquals(Long.valueOf(101L), tl.getValue().getRefId());
        assertEquals("system", tl.getValue().getOperator());
    }

    @Test
    void alertMergesIntoOpenCandidateWithSameEntityAndRuleFamily() {
        Incident cand = incident(900L, "NEW");
        cand.setAlertCount(2);
        cand.setSeverity(2);
        cand.setLastAlertTime(LocalDateTime.now().minusMinutes(10));
        SecurityRule rule = new SecurityRule();
        rule.setAttackTactic("Credential-Access");
        when(ruleMapper.selectById(5L)).thenReturn(rule);
        when(incidentMapper.findMergeCandidate(eq("1.1.1.1"), eq("bob"), eq("host-1"), eq(true),
                eq("暴力破解"), eq("Credential-Access"), any())).thenReturn(cand);

        AlertEvent a = alert(102L, "暴力破解", 4, "1.1.1.1", "bob", "host-1", 5L);
        Incident merged = svc.onAlert(a);

        verify(incidentMapper).mergeAlert(eq(900L), eq(4), eq(a.getEventTime()), eq("暴力破解"),
                eq("Credential-Access"), eq("1.1.1.1"), eq("bob"), eq("host-1"));
        verify(incidentMapper, never()).insert(any());
        verify(alertMapper).updateById(argThat((AlertEvent x) -> Long.valueOf(102L).equals(x.getId())
                && Long.valueOf(900L).equals(x.getIncidentId())));
        verify(timelineMapper).insert(argThat(t -> IncidentTimeline.TYPE_ALERT.equals(t.getItemType())
                && Long.valueOf(900L).equals(t.getIncidentId())));
        assertEquals(3, merged.getAlertCount());
        assertEquals(4, merged.getSeverity());
        assertEquals("Credential-Access", merged.getAttackTactic(), "合并时补全战术");
    }

    @Test
    void alertWithoutEntityStillUsesEntityFreeCandidateQuery() {
        when(incidentMapper.findMergeCandidate(isNull(), isNull(), isNull(), eq(false),
                isNull(), isNull(), any())).thenReturn(null);
        assignIdOnInsert(901L);
        Incident inc = svc.onAlert(alert(103L, null, 3, null, null, null, null));
        assertNotNull(inc);
        verify(incidentMapper).findMergeCandidate(isNull(), isNull(), isNull(), eq(false),
                isNull(), isNull(), any());
    }

    @Test
    void disabledServiceDoesNothing() {
        ReflectionTestUtils.setField(svc, "enabled", false);
        assertNull(svc.onAlert(alert(104L, "x", 3, "1.1.1.1", "bob", null, null)));
        verifyNoInteractions(incidentMapper, timelineMapper, alertMapper, ruleMapper);
    }

    @Test
    void ruleLookupFailureFallsBackToNullTactic() {
        when(ruleMapper.selectById(5L)).thenThrow(new RuntimeException("db down"));
        when(incidentMapper.findMergeCandidate(any(), any(), any(), anyBoolean(), any(), isNull(), any())).thenReturn(null);
        assignIdOnInsert(902L);
        Incident inc = svc.onAlert(alert(105L, "C&C通信", 5, "2.2.2.2", null, null, 5L));
        assertNotNull(inc);
        assertNull(inc.getAttackTactic());
    }

    // ==================== 状态机 ====================

    @Test
    void rejectsUnknownTargetAndSameStatus() {
        assertTrue(assertThrows(IllegalArgumentException.class,
                () -> svc.changeStatus(1L, "WHATEVER", "alice", "x")).getMessage().contains("目标状态"));
        scopeReturns(incident(1L, "NEW"));
        assertTrue(assertThrows(IllegalArgumentException.class,
                () -> svc.changeStatus(1L, "NEW", "alice", "x")).getMessage().contains("已处于"));
    }

    @Test
    void newToInProgressMovesStateAndWritesTimeline() {
        scopeReturns(incident(1L, "NEW"));
        Incident out = svc.changeStatus(1L, "IN_PROGRESS", "alice", null);
        assertNotNull(out);
        assertEquals("IN_PROGRESS", out.getStatus());
        verify(incidentMapper).clearCloseInfo(1L, "IN_PROGRESS");
        verify(timelineMapper).insert(argThat(t -> IncidentTimeline.TYPE_STATUS.equals(t.getItemType())
                && t.getContent().contains("NEW → IN_PROGRESS") && "alice".equals(t.getOperator())));
        verify(alertMapper, never()).updateStatusByIncident(anyLong(), anyInt(), any(), any());
    }

    @Test
    void closingRequiresRemarkAndSyncsAlerts() {
        scopeReturns(incident(1L, "IN_PROGRESS"));
        assertTrue(assertThrows(IllegalArgumentException.class,
                () -> svc.changeStatus(1L, "CLOSED", "alice", "  ")).getMessage().contains("备注"));
        verify(incidentMapper, never()).updateById(any());

        Incident out = svc.changeStatus(1L, "CLOSED", "alice", "已封禁源IP并加固");
        assertEquals("CLOSED", out.getStatus());
        assertEquals("已封禁源IP并加固", out.getCloseRemark());
        assertEquals("alice", out.getClosedBy());
        assertNotNull(out.getCloseTime());
        verify(incidentMapper).updateById(argThat((Incident i) -> "CLOSED".equals(i.getStatus())
                && "已封禁源IP并加固".equals(i.getCloseRemark()) && i.getCloseTime() != null));
        verify(alertMapper).updateStatusByIncident(1L, 3, null, null);
        verify(timelineMapper).insert(argThat(t -> t.getContent().contains("IN_PROGRESS → CLOSED")
                && t.getContent().contains("已封禁源IP并加固")));
    }

    @Test
    void markingFalsePositiveSyncsAlertFeedback() {
        scopeReturns(incident(1L, "IN_PROGRESS"));
        Incident out = svc.changeStatus(1L, "FALSE_POSITIVE", "alice", "扫描器误报");
        assertEquals("FALSE_POSITIVE", out.getStatus());
        verify(alertMapper).updateStatusByIncident(1L, 2, "FALSE_POSITIVE", "alice");
    }

    @Test
    void closedCanReopenAndCannotJumpBackToNew() {
        scopeReturns(incident(2L, "CLOSED"));
        assertTrue(assertThrows(IllegalArgumentException.class,
                () -> svc.changeStatus(2L, "NEW", "alice", "x")).getMessage().contains("非法状态流转"));

        Incident out = svc.changeStatus(2L, "IN_PROGRESS", "alice", "复核后重新处理");
        assertEquals("IN_PROGRESS", out.getStatus());
        assertNull(out.getCloseRemark());
        assertNull(out.getCloseTime());
        verify(incidentMapper).clearCloseInfo(2L, "IN_PROGRESS");
        // 重新打开时不改关联告警
        verify(alertMapper, never()).updateStatusByIncident(anyLong(), anyInt(), any(), any());
    }

    @Test
    void falsePositiveCanReopenAndClosedCanBeReclassified() {
        scopeReturns(incident(3L, "FALSE_POSITIVE"));
        Incident reopened = svc.changeStatus(3L, "IN_PROGRESS", "alice", "补充证据");
        assertEquals("IN_PROGRESS", reopened.getStatus());

        scopeReturns(incident(4L, "CLOSED"));
        Incident reclassified = svc.changeStatus(4L, "FALSE_POSITIVE", "bob", "复盘确认误报");
        assertEquals("FALSE_POSITIVE", reclassified.getStatus());
        verify(alertMapper).updateStatusByIncident(4L, 2, "FALSE_POSITIVE", "bob");
    }

    @Test
    void missingOrOutOfScopeIncidentReturnsNull() {
        scopeReturns(null);
        assertNull(svc.changeStatus(99L, "IN_PROGRESS", "alice", null));
        assertNull(svc.assign(99L, "alice", "bob"));
        assertFalse(svc.addNote(99L, "备注", "bob"));
        assertNull(svc.detail(99L));
        verify(incidentMapper, never()).updateById(any());
    }

    // ==================== 指派 / 备注 ====================

    @Test
    void assignValidatesAndWritesTimeline() {
        scopeReturns(incident(5L, "NEW"));
        assertThrows(IllegalArgumentException.class, () -> svc.assign(5L, " ", "alice"));
        Incident out = svc.assign(5L, "alice", "bob");
        assertEquals("alice", out.getAssignee());
        verify(incidentMapper).updateById(argThat((Incident i) -> Long.valueOf(5L).equals(i.getId())
                && "alice".equals(i.getAssignee())));
        verify(timelineMapper).insert(argThat(t -> IncidentTimeline.TYPE_ASSIGN.equals(t.getItemType())
                && t.getContent().contains("→ alice") && "bob".equals(t.getOperator())));
    }

    @Test
    void noteValidatesAndWritesTimeline() {
        scopeReturns(incident(6L, "IN_PROGRESS"));
        assertThrows(IllegalArgumentException.class, () -> svc.addNote(6L, "   ", "alice"));
        assertTrue(svc.addNote(6L, "已联系业务方确认", "alice"));
        verify(timelineMapper).insert(argThat(t -> IncidentTimeline.TYPE_NOTE.equals(t.getItemType())
                && "已联系业务方确认".equals(t.getContent())));
    }

    @Test
    void detailAssemblesIncidentTimelineAndAlerts() {
        scopeReturns(incident(7L, "NEW"));
        when(timelineMapper.listByIncident(7L)).thenReturn(List.of(new IncidentTimeline()));
        when(alertMapper.selectByIncident(7L)).thenReturn(List.of(new AlertEvent()));
        Map<String, Object> d = svc.detail(7L);
        assertNotNull(d);
        assertTrue(d.get("incident") instanceof Incident);
        assertEquals(1, ((List<?>) d.get("timeline")).size());
        assertEquals(1, ((List<?>) d.get("alerts")).size());
        assertEquals(false, d.get("overdue"));
    }

    // ==================== SLA 与统计 ====================

    @Test
    void slaHoursAreParsedPerSeverityAndFallBackToDefault() {
        Map<Integer, Integer> m = IncidentService.parseSla("1:2, 3:12, bad, 9:5, 4:-1");
        assertEquals(2, m.get(1));
        assertEquals(12, m.get(3));
        assertNull(m.get(9));
        assertNull(m.get(4));
        // 全部非法时回退默认表
        assertEquals(24, IncidentService.parseSla("bad").get(3));
        assertEquals(72, IncidentService.parseSla(null).get(5));

        ReflectionTestUtils.setField(svc, "slaHours", "2:3");
        when(incidentMapper.findMergeCandidate(any(), any(), any(), anyBoolean(), any(), any(), any())).thenReturn(null);
        assignIdOnInsert(903L);
        Incident inc = svc.onAlert(alert(106L, "x", 2, "9.9.9.9", null, null, null));
        assertTrue(inc.getSlaDueTime().isAfter(LocalDateTime.now().plusHours(3).minusMinutes(1)));
        assertTrue(inc.getSlaDueTime().isBefore(LocalDateTime.now().plusHours(3).plusMinutes(1)));
        // 未配置的严重度回退 24h
        Incident other = svc.onAlert(alert(107L, "y", 4, "9.9.9.1", null, null, null));
        assertTrue(other.getSlaDueTime().isAfter(LocalDateTime.now().plusHours(23)));
        assertTrue(other.getSlaDueTime().isBefore(LocalDateTime.now().plusHours(25)));
    }

    @Test
    void statisticsAggregatesStatusSeverityOverdueAndMttr() {
        when(scopeHelper.current()).thenReturn(null);
        when(incidentMapper.countByStatus(any())).thenReturn(List.of(
                row("status", "NEW", 2L), row("status", "IN_PROGRESS", 3L),
                row("status", "CLOSED", 4L), row("status", "FALSE_POSITIVE", 1L)));
        when(incidentMapper.countBySeverity(any())).thenReturn(List.of(
                row("severity", 4, 5L), row("severity", 3, 5L)));
        when(incidentMapper.countOverdue(any())).thenReturn(2L);
        when(incidentMapper.avgMttrSeconds(any())).thenReturn(1800L);

        Map<String, Object> st = svc.statistics(30);
        assertEquals(30, st.get("days"));
        assertEquals(10L, st.get("total"));
        assertEquals(5L, st.get("open"));
        assertEquals(2L, st.get("overdue"));
        assertEquals(1800L, st.get("mttrSeconds"));
        @SuppressWarnings("unchecked")
        Map<String, Long> byStatus = (Map<String, Long>) st.get("byStatus");
        assertEquals(3L, byStatus.get("IN_PROGRESS"));
        assertEquals(1L, byStatus.get("FALSE_POSITIVE"));
        @SuppressWarnings("unchecked")
        Map<String, Long> bySeverity = (Map<String, Long>) st.get("bySeverity");
        assertEquals(5L, bySeverity.get("4"));
        // 缺省 days 与越界 days 收敛
        svc.statistics(null);
        svc.statistics(9999);
        verify(incidentMapper, atLeastOnce()).countOverdue(any());
    }

    @Test
    void statisticsHandlesNullMttr() {
        when(incidentMapper.countByStatus(any())).thenReturn(List.of());
        when(incidentMapper.countBySeverity(any())).thenReturn(null);
        when(incidentMapper.avgMttrSeconds(any())).thenReturn(null);
        Map<String, Object> st = svc.statistics(null);
        assertEquals(0L, st.get("total"));
        assertEquals(0L, st.get("mttrSeconds"));
        assertEquals(0L, st.get("open"));
    }

    private static Map<String, Object> row(String k, Object v, long cnt) {
        Map<String, Object> m = new java.util.LinkedHashMap<>();
        m.put(k, v);
        m.put("cnt", cnt);
        return m;
    }
}
