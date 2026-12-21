package com.audit.threatintel;

import com.audit.common.PageResult;
import com.audit.concurrent.ThreadPoolManager;
import com.audit.config.ThreatIntelProperties;
import com.audit.entity.AlertEvent;
import com.audit.entity.AuditLog;
import com.audit.entity.IocHit;
import com.audit.entity.ThreatIoc;
import com.audit.mapper.IocHitMapper;
import com.audit.mapper.ThreatIocMapper;
import com.audit.query.AuditLogQuery;
import com.audit.search.LogSearchEngine;
import com.audit.service.AlertService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** R2 回溯狩猎：按 IOC 关键字检索、命中留痕去重、汇总告警、上限与错误隔离、异步提交 */
class RetroHuntServiceTest {

    private LogSearchEngine engine;
    private ThreatIocMapper iocMapper;
    private IocHitMapper hitMapper;
    private AlertService alertService;
    private ThreadPoolManager poolManager;
    private ThreatIntelProperties props;
    private RetroHuntService svc;

    @BeforeEach
    void setUp() {
        engine = mock(LogSearchEngine.class);
        iocMapper = mock(ThreatIocMapper.class);
        hitMapper = mock(IocHitMapper.class);
        alertService = mock(AlertService.class);
        poolManager = mock(ThreadPoolManager.class);
        props = new ThreatIntelProperties();
        props.setRetroHuntDays(7);
        props.setRetroHuntMaxIocs(20);
        props.setRetroHuntSampleLimit(50);
        when(engine.engineName()).thenReturn("mysql");
        svc = new RetroHuntService(engine, iocMapper, hitMapper, alertService, poolManager, props);
    }

    private static ThreatIoc ioc(long id, String type, String value) {
        ThreatIoc i = new ThreatIoc();
        i.setId(id);
        i.setIocType(type);
        i.setIocValue(value);
        i.setConfidence(80);
        i.setSeverity(4);
        return i;
    }

    private static AuditLog log(long id, String src, String dst, String user, String host, String raw) {
        AuditLog l = new AuditLog();
        l.setId(id);
        l.setEventId("EV" + id);
        l.setSourceIp(src);
        l.setDestIp(dst);
        l.setUserName(user);
        l.setHostName(host);
        l.setLogTime(LocalDateTime.now().minusHours(1));
        l.setRawMessage(raw);
        return l;
    }

    @Test
    void huntSearchesHitsRecordsAndRaisesConsolidatedAlert() {
        ThreatIoc i = ioc(1L, "ip", "203.0.113.9");
        AuditLog a = log(10, "203.0.113.9", "10.0.0.5", "bob", "host-1", "conn from 203.0.113.9");
        AuditLog b = log(11, "10.0.0.5", "203.0.113.9", "bob", "host-1", "conn to 203.0.113.9");
        when(engine.search(any(AuditLogQuery.class), eq(1L), anyLong()))
                .thenReturn(PageResult.of(List.of(a, b), 2, 1, 50));
        when(hitMapper.countByIocEvent(eq(1L), anyString())).thenReturn(0L);

        Map<String, Object> out = svc.hunt(List.of(i), 7);

        assertEquals("mysql", out.get("engine"));
        assertEquals(7, out.get("days"));
        assertEquals(1, out.get("iocCount"));
        assertEquals(2L, out.get("totalHits"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> results = (List<Map<String, Object>>) out.get("results");
        assertEquals(2, results.get(0).get("newHits"));
        assertEquals(true, results.get(0).get("alertRaised"));
        assertNull(results.get(0).get("error"));

        ArgumentCaptor<AuditLogQuery> qc = ArgumentCaptor.forClass(AuditLogQuery.class);
        verify(engine).search(qc.capture(), eq(1L), eq(50L));
        assertEquals("203.0.113.9", qc.getValue().keyword);
        assertNull(qc.getValue().scope, "回溯是系统级检索，不带用户数据范围");
        assertNotNull(qc.getValue().startTime);

        ArgumentCaptor<IocHit> hc = ArgumentCaptor.forClass(IocHit.class);
        verify(hitMapper, times(2)).insert(hc.capture());
        IocHit h0 = hc.getAllValues().get(0);
        assertEquals("sourceIp", h0.getHitField());
        assertEquals(1L, h0.getIocId());
        assertEquals("EV10", h0.getEventId());
        assertEquals(100, h0.getRiskScore(), "80 + 4*5 = 100");
        assertEquals("destIp", hc.getAllValues().get(1).getHitField());

        ArgumentCaptor<AlertEvent> ac = ArgumentCaptor.forClass(AlertEvent.class);
        verify(alertService).createAlert(ac.capture());
        AlertEvent alert = ac.getValue();
        assertTrue(alert.getAlertTitle().contains("回溯命中"));
        assertTrue(alert.getAlertTitle().contains("203.0.113.9"));
        assertTrue(alert.getAlertTitle().contains("2 条"));
        assertEquals("RETRO-ip", alert.getRuleName());
        assertEquals(4, alert.getThreatLevel());
        assertEquals("203.0.113.9", alert.getSourceIp());
        verify(iocMapper).incrementHit(eq(1L), any(LocalDateTime.class));
    }

    @Test
    void existingHitsAreNotDuplicatedOnRerun() {
        ThreatIoc i = ioc(1L, "ip", "203.0.113.9");
        AuditLog a = log(10, "203.0.113.9", null, null, null, "x");
        when(engine.search(any(), eq(1L), anyLong())).thenReturn(PageResult.of(List.of(a), 1, 1, 50));
        when(hitMapper.countByIocEvent(1L, "EV10")).thenReturn(1L);

        Map<String, Object> out = svc.hunt(List.of(i), 7);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> results = (List<Map<String, Object>>) out.get("results");
        assertEquals(0, results.get(0).get("newHits"));
        verify(hitMapper, never()).insert(any());
        // 命中仍会汇总告警（总命中数 > 0）
        verify(alertService).createAlert(any(AlertEvent.class));
    }

    @Test
    void zeroHitIocNeitherAlertsNorIncrements() {
        ThreatIoc i = ioc(1L, "ip", "198.51.100.1");
        when(engine.search(any(), eq(1L), anyLong())).thenReturn(PageResult.of(List.of(), 0, 1, 50));
        Map<String, Object> out = svc.hunt(List.of(i), 7);
        assertEquals(0L, out.get("totalHits"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> results = (List<Map<String, Object>>) out.get("results");
        assertEquals(false, results.get(0).get("alertRaised"));
        verifyNoInteractions(alertService);
        verify(iocMapper, never()).incrementHit(anyLong(), any());
    }

    @Test
    void engineFailureIsIsolatedPerIoc() {
        ThreatIoc bad = ioc(1L, "ip", "198.51.100.1");
        ThreatIoc good = ioc(2L, "domain", "evil.example");
        when(engine.search(argThat(q -> q != null && "198.51.100.1".equals(q.keyword)), eq(1L), anyLong()))
                .thenThrow(new IllegalStateException("ES timeout"));
        when(engine.search(argThat(q -> q != null && "evil.example".equals(q.keyword)), eq(1L), anyLong()))
                .thenReturn(PageResult.of(List.of(), 0, 1, 50));

        Map<String, Object> out = svc.hunt(List.of(bad, good), 7);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> results = (List<Map<String, Object>>) out.get("results");
        assertEquals("ES timeout", results.get(0).get("error"));
        assertNull(results.get(1).get("error"));
    }

    @Test
    void daysAreClampedAndIocListTruncatedByMaxIocs() {
        props.setRetroHuntMaxIocs(2);
        List<ThreatIoc> many = List.of(ioc(1, "ip", "1.1.1.1"), ioc(2, "ip", "2.2.2.2"), ioc(3, "ip", "3.3.3.3"));
        when(engine.search(any(), eq(1L), anyLong())).thenReturn(PageResult.of(List.of(), 0, 1, 50));

        Map<String, Object> out = svc.hunt(many, 500);
        assertEquals(90, out.get("days"), "回溯天数上限 90");
        assertEquals(2, out.get("iocCount"));
        assertEquals(1, out.get("iocSkipped"));
        verify(engine, times(2)).search(any(), eq(1L), anyLong());
    }

    @Test
    void huntAllUsesEnabledIocsAndHuntByIdsLooksUpEach() {
        ThreatIoc i = ioc(1L, "ip", "1.1.1.1");
        when(iocMapper.selectAllEnabled()).thenReturn(List.of(i));
        when(iocMapper.selectById(1L)).thenReturn(i);
        when(engine.search(any(), eq(1L), anyLong())).thenReturn(PageResult.of(List.of(), 0, 1, 50));
        assertEquals(1, svc.huntAll(0).get("iocCount"));
        assertEquals(1, svc.huntByIds(List.of(1L, 999L), 3).get("iocCount"));
    }

    @Test
    void asyncHuntSubmitsToWritePoolAndSwallowsRejection() {
        ExecutorService pool = mock(ExecutorService.class);
        when(poolManager.getWritePool()).thenReturn(pool);
        svc.huntAsync(List.of(ioc(1L, "ip", "1.1.1.1")), 7);
        verify(pool).submit(any(Runnable.class));

        when(pool.submit(any(Runnable.class))).thenThrow(new RejectedExecutionException("full"));
        assertDoesNotThrow(() -> svc.huntAsync(List.of(ioc(2L, "ip", "2.2.2.2")), 7));
        assertDoesNotThrow(() -> svc.huntAsync(List.of(), 7));
    }

    @Test
    void hitFieldFallsBackForDomainAndUrl() {
        ThreatIoc i = ioc(1L, "domain", "evil.example.com");
        AuditLog a = log(10, "10.0.0.1", "10.0.0.2", "u", "h", "dns query evil.example.com");
        when(engine.search(any(), eq(1L), anyLong())).thenReturn(PageResult.of(List.of(a), 1, 1, 50));
        when(hitMapper.countByIocEvent(eq(1L), anyString())).thenReturn(0L);
        svc.hunt(List.of(i), 7);
        ArgumentCaptor<IocHit> hc = ArgumentCaptor.forClass(IocHit.class);
        verify(hitMapper).insert(hc.capture());
        assertEquals("rawMessage", hc.getValue().getHitField());

        ThreatIoc u = ioc(2L, "url", "http://evil.example.com/a.exe");
        AuditLog b = log(11, null, null, null, null, "GET http://evil.example.com/a.exe");
        when(engine.search(argThat(q -> q != null && q.keyword.startsWith("http")), eq(1L), anyLong()))
                .thenReturn(PageResult.of(List.of(b), 1, 1, 50));
        when(hitMapper.countByIocEvent(eq(2L), anyString())).thenReturn(0L);
        reset(hitMapper);
        when(hitMapper.countByIocEvent(eq(2L), anyString())).thenReturn(0L);
        svc.hunt(List.of(u), 7);
        ArgumentCaptor<IocHit> hc2 = ArgumentCaptor.forClass(IocHit.class);
        verify(hitMapper).insert(hc2.capture());
        assertEquals("url", hc2.getValue().getHitField());
    }
}
