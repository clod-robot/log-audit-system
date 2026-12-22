package com.audit.ueba;

import com.audit.common.PageResult;
import com.audit.entity.AlertEvent;
import com.audit.entity.BehaviorAnomaly;
import com.audit.entity.EntityRiskSnapshot;
import com.audit.entity.IocHit;
import com.audit.mapper.AlertEventMapper;
import com.audit.mapper.BehaviorAnomalyMapper;
import com.audit.mapper.EntityRiskSnapshotMapper;
import com.audit.mapper.IocHitMapper;
import com.audit.mapper.ResponseExecutionMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** R3 实体风险：信号映射、衰减汇总、一跳传播、上限与快照覆盖写、查询校验 */
class EntityRiskServiceTest {

    private AlertEventMapper alertMapper;
    private IocHitMapper iocMapper;
    private BehaviorAnomalyMapper anomalyMapper;
    private ResponseExecutionMapper responseMapper;
    private EntityRiskSnapshotMapper snapshotMapper;
    private UebaProperties props;
    private EntityRiskService svc;

    @BeforeEach
    void setUp() {
        alertMapper = mock(AlertEventMapper.class);
        iocMapper = mock(IocHitMapper.class);
        anomalyMapper = mock(BehaviorAnomalyMapper.class);
        responseMapper = mock(ResponseExecutionMapper.class);
        snapshotMapper = mock(EntityRiskSnapshotMapper.class);
        props = new UebaProperties();
        svc = new EntityRiskService(alertMapper, iocMapper, anomalyMapper, responseMapper,
                snapshotMapper, new RiskScoringService(), props);
    }

    private static AlertEvent alert(Integer level, String src, String dst, String user, String asset) {
        AlertEvent a = new AlertEvent();
        a.setId(1L);
        a.setAlertTitle("t");
        a.setThreatLevel(level);
        a.setSourceIp(src);
        a.setDestIp(dst);
        a.setUserName(user);
        a.setAssetName(asset);
        // 未来时间：衰减权重恒为 1，保证断言确定
        LocalDateTime t = LocalDateTime.now().plusMinutes(10);
        a.setEventTime(t);
        a.setCreateTime(t);
        return a;
    }

    private static IocHit hit(String type, String value, Integer score, String src, String dst, String user, String host) {
        IocHit h = new IocHit();
        h.setIocType(type);
        h.setIocValue(value);
        h.setRiskScore(score);
        h.setSourceIp(src);
        h.setDestIp(dst);
        h.setUserName(user);
        h.setHostName(host);
        h.setEventTime(LocalDateTime.now().plusMinutes(10));
        return h;
    }

    private static BehaviorAnomaly anomaly(String subjectType, String subjectKey, String dim, Integer score) {
        BehaviorAnomaly b = new BehaviorAnomaly();
        b.setSubjectType(subjectType);
        b.setSubjectKey(subjectKey);
        b.setDimension(dim);
        b.setAnomalyType("类型-" + dim);
        b.setDeviationScore(score);
        b.setEventTime(LocalDateTime.now().plusMinutes(10));
        return b;
    }

    private static Map<String, Object> response(Integer status, String action, String src, String dst,
                                                String user, String asset) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", 1L);
        m.put("status", status);
        m.put("actionName", action);
        m.put("createTime", LocalDateTime.now().plusMinutes(10));
        m.put("sourceIp", src);
        m.put("destIp", dst);
        m.put("userName", user);
        m.put("assetName", asset);
        return m;
    }

    @SuppressWarnings("unchecked")
    private List<EntityRiskSnapshot> runAndCapture() {
        svc.recalc();
        ArgumentCaptor<List<EntityRiskSnapshot>> cap = ArgumentCaptor.forClass(List.class);
        verify(snapshotMapper, atLeastOnce()).batchUpsert(cap.capture());
        List<EntityRiskSnapshot> all = new ArrayList<>();
        cap.getAllValues().forEach(all::addAll);
        return all;
    }

    private static EntityRiskSnapshot find(List<EntityRiskSnapshot> list, String type, String value) {
        return list.stream().filter(s -> type.equals(s.getEntityType()) && value.equals(s.getEntityValue()))
                .findFirst().orElse(null);
    }

    @Test
    void alertsMapToEntitiesAndPropagateOneHop() {
        when(alertMapper.selectRiskSignals(any(), anyInt())).thenReturn(List.of(
                alert(5, "1.1.1.1", "2.2.2.2", "alice", "web-01"),
                alert(4, "1.1.1.1", "3.3.3.3", "alice", "web-01")));
        props.setPropagationMinSourceScore(25);

        List<EntityRiskSnapshot> snaps = runAndCapture();
        assertEquals(6, snaps.size(), "IP×3 + USER + HOST + ASSET");

        // 基础分：alice=24+16=40, web-01=40, 1.1.1.1=40, 2.2.2.2=24, 3.3.3.3=16
        // 传播：alice(40)->web-01 +20；web-01(40)->2.2.2.2 +20 与 3.3.3.3 +20（仅一跳，按基础分）
        EntityRiskSnapshot user = find(snaps, "USER", "alice");
        assertEquals(40, user.getRiskScore());
        assertEquals("MEDIUM", user.getRiskLevel());
        assertEquals(40.0, user.getAlertScore(), 1e-9);
        assertEquals(0.0, user.getPropagationScore(), 1e-9);
        assertEquals(2, user.getAlertCount());

        EntityRiskSnapshot host = find(snaps, "HOST", "web-01");
        assertEquals(60, host.getRiskScore());
        assertEquals("HIGH", host.getRiskLevel());
        assertEquals(40.0, host.getAlertScore(), 1e-9);
        assertEquals(20.0, host.getPropagationScore(), 1e-9);
        assertTrue(host.getFactorsJson().contains("PROPAGATION"));
        assertTrue(host.getFactorsJson().contains("USER:alice"));
        assertTrue(host.getFactorsJson().contains("halfLifeHours"));

        EntityRiskSnapshot ipA = find(snaps, "IP", "1.1.1.1");
        assertEquals(40, ipA.getRiskScore());
        assertEquals(0.0, ipA.getPropagationScore(), 1e-9);

        EntityRiskSnapshot ipB = find(snaps, "IP", "2.2.2.2");
        assertEquals(44, ipB.getRiskScore());
        assertEquals(20.0, ipB.getPropagationScore(), 1e-9);

        EntityRiskSnapshot ipC = find(snaps, "IP", "3.3.3.3");
        assertEquals(36, ipC.getRiskScore());
        assertEquals(20.0, ipC.getPropagationScore(), 1e-9);

        EntityRiskSnapshot asset = find(snaps, "ASSET", "web-01");
        assertEquals(40, asset.getRiskScore());
        assertEquals(0.0, asset.getPropagationScore(), 1e-9, "ASSET 不参与传播链");

        verify(snapshotMapper).deleteStale(any());
        verify(snapshotMapper, never()).batchUpsert(argThat(l -> l != null && l.isEmpty()));
    }

    @Test
    void propagationIsOneHopOnlyEvenWhenTargetIsHigh() {
        when(alertMapper.selectRiskSignals(any(), anyInt())).thenReturn(List.of(
                alert(5, null, "9.9.9.9", "bob", "db-01"),   // bob +24, db-01 +24, 9.9.9.9 +24
                alert(3, null, null, "bob", null)));          // bob +10 -> 34
        props.setPropagationMinSourceScore(30);
        props.setPropagationMaxTargets(10);

        List<EntityRiskSnapshot> snaps = runAndCapture();
        EntityRiskSnapshot bob = find(snaps, "USER", "bob");
        assertEquals(34, bob.getRiskScore());
        assertEquals(0.0, bob.getPropagationScore(), 1e-9);

        // db-01 基础 24 < 30 不传播；仅收到 bob 的 34*0.5=17 → 41
        EntityRiskSnapshot db = find(snaps, "HOST", "db-01");
        assertEquals(41, db.getRiskScore());
        assertEquals(17.0, db.getPropagationScore(), 1e-9);

        // 若发生链式传播，db-01(41>=30) 会再传播给 9.9.9.9；这里必须为 0
        EntityRiskSnapshot ip = find(snaps, "IP", "9.9.9.9");
        assertEquals(24, ip.getRiskScore());
        assertEquals(0.0, ip.getPropagationScore(), 1e-9);
    }

    @Test
    void propagationRespectsMaxTargetsAndMaxScore() {
        when(alertMapper.selectRiskSignals(any(), anyInt())).thenReturn(List.of(
                alert(5, null, null, "u1", "h1"),
                alert(5, null, null, "u1", "h2"),
                alert(5, null, null, "u1", "h3"),
                alert(5, null, null, "u1", "h4")));
        props.setPropagationMinSourceScore(20);
        props.setPropagationFactor(1.0);
        props.setPropagationMaxScore(10);
        props.setPropagationMaxTargets(2);

        List<EntityRiskSnapshot> snaps = runAndCapture();
        // u1=96，4 个主机各 24；按目标名排序取前 2 个（h1、h2）；96*1.0 截断到 10
        assertEquals(10.0, find(snaps, "HOST", "h1").getPropagationScore(), 1e-9);
        assertEquals(34, find(snaps, "HOST", "h1").getRiskScore());
        assertEquals(10.0, find(snaps, "HOST", "h2").getPropagationScore(), 1e-9);
        assertEquals(0.0, find(snaps, "HOST", "h3").getPropagationScore(), 1e-9);
        assertEquals(24, find(snaps, "HOST", "h3").getRiskScore());
        assertEquals(0.0, find(snaps, "HOST", "h4").getPropagationScore(), 1e-9);
        assertTrue(find(snaps, "HOST", "h1").getFactorsJson().contains("PROPAGATION"));
    }

    @Test
    void propagationDisabledKeepsBaseScores() {
        when(alertMapper.selectRiskSignals(any(), anyInt())).thenReturn(List.of(
                alert(5, "1.1.1.1", "2.2.2.2", "alice", "web-01")));
        props.setPropagationEnabled(false);
        List<EntityRiskSnapshot> snaps = runAndCapture();
        for (EntityRiskSnapshot s : snaps) {
            assertEquals(0.0, s.getPropagationScore(), 1e-9);
            assertEquals(24, s.getRiskScore());
        }
    }

    @Test
    void iocBehaviorAndResponseSignalsAreMapped() {
        props.setPropagationEnabled(false);
        when(iocMapper.selectSince(any(), anyInt())).thenReturn(List.of(
                hit("ip", "6.6.6.6", 80, "6.6.6.6", null, null, "srv-9")));     // IOC raw = 35
        when(anomalyMapper.selectSince(any(), anyInt())).thenReturn(List.of(
                anomaly("USER", "carol", "SEASONAL_EWMA", 80),                    // raw = 24
                anomaly("ASSET", "srv-9", "RARE_COMBO", 50)));                    // raw = 15
        when(responseMapper.selectRiskSignals(any(), anyInt())).thenReturn(List.of(
                response(1, "block_ip", "7.7.7.7", null, "carol", "srv-9")));    // raw = 8

        List<EntityRiskSnapshot> snaps = runAndCapture();

        EntityRiskSnapshot ip = find(snaps, "IP", "6.6.6.6");
        assertEquals(35, ip.getRiskScore());
        assertEquals(35.0, ip.getIocScore(), 1e-9);
        assertEquals(1, ip.getIocCount());
        assertTrue(ip.getFactorsJson().contains("IOC"));

        EntityRiskSnapshot host = find(snaps, "HOST", "srv-9");
        assertEquals(58, host.getRiskScore(), "IOC 35 + 行为 15 + 响应 8");
        assertEquals(35.0, host.getIocScore(), 1e-9);
        assertEquals(15.0, host.getBehaviorScore(), 1e-9);
        assertEquals(8.0, host.getResponseScore(), 1e-9);
        assertEquals(0, host.getAlertCount());
        assertEquals(1, host.getIocCount());
        assertEquals(1, host.getAnomalyCount());
        assertEquals(1, host.getResponseCount());

        EntityRiskSnapshot asset = find(snaps, "ASSET", "srv-9");
        assertEquals(58, asset.getRiskScore());

        EntityRiskSnapshot carol = find(snaps, "USER", "carol");
        assertEquals(32, carol.getRiskScore(), "行为 24 + 响应 8");
        assertEquals(24.0, carol.getBehaviorScore(), 1e-9);
        assertEquals(8.0, carol.getResponseScore(), 1e-9);

        EntityRiskSnapshot ip7 = find(snaps, "IP", "7.7.7.7");
        assertEquals(8, ip7.getRiskScore());
        assertEquals("INFO", ip7.getRiskLevel());
        assertEquals(8.0, ip7.getResponseScore(), 1e-9);
    }

    @Test
    void responseFailureHasLowerWeight() {
        props.setPropagationEnabled(false);
        when(responseMapper.selectRiskSignals(any(), anyInt())).thenReturn(List.of(
                response(0, "notify", null, null, "dave", null)));
        List<EntityRiskSnapshot> snaps = runAndCapture();
        assertEquals(1, snaps.size());
        assertEquals(4.0, snaps.get(0).getResponseScore(), 1e-9);
        assertEquals(4, snaps.get(0).getRiskScore());
    }

    @Test
    void emptySignalsClearStaleSnapshots() {
        when(alertMapper.selectRiskSignals(any(), anyInt())).thenReturn(null);
        when(iocMapper.selectSince(any(), anyInt())).thenReturn(List.of());
        when(anomalyMapper.selectSince(any(), anyInt())).thenReturn(List.of());
        when(responseMapper.selectRiskSignals(any(), anyInt())).thenReturn(List.of());

        Map<String, Object> r = svc.recalc();
        assertEquals(0, r.get("entities"));
        assertEquals(0, r.get("written"));
        assertEquals(0, r.get("propagatedTargets"));
        assertTrue(((List<?>) r.get("top")).isEmpty());
        verify(snapshotMapper, never()).batchUpsert(anyList());
        verify(snapshotMapper).deleteStale(any());
        @SuppressWarnings("unchecked")
        Map<String, Object> scanned = (Map<String, Object>) r.get("scanned");
        assertEquals(0, scanned.get("alerts"));
        @SuppressWarnings("unchecked")
        Map<String, Object> truncated = (Map<String, Object>) r.get("truncated");
        assertEquals(false, truncated.get("alerts"));
    }

    @Test
    void scanLimitMarksTruncated() {
        props.setRiskMaxSignals(100);
        when(alertMapper.selectRiskSignals(any(), eq(100))).thenReturn(List.of(
                alert(1, null, null, "u", null), alert(1, null, null, "u", null)));
        Map<String, Object> r = svc.recalc();
        assertNotNull(r.get("top"));
        when(alertMapper.selectRiskSignals(any(), anyInt())).thenAnswer(inv -> {
            int lim = inv.getArgument(1);
            List<AlertEvent> many = new ArrayList<>();
            for (int i = 0; i < lim; i++) many.add(alert(1, null, null, "u" + i, null));
            return many;
        });
        Map<String, Object> r2 = svc.recalc();
        @SuppressWarnings("unchecked")
        Map<String, Object> truncated = (Map<String, Object>) r2.get("truncated");
        assertEquals(true, truncated.get("alerts"));
        assertEquals(100, r2.get("entities"));
        assertEquals(100, r2.get("written"));
    }

    @Test
    void pageValidatesAndNormalizesQuery() {
        EntityRiskSnapshot s = new EntityRiskSnapshot();
        s.setEntityType("USER");
        s.setEntityValue("alice");
        s.setRiskScore(70);
        s.setFactorsJson("{}");
        when(snapshotMapper.selectPageRisk("USER", 10, "ali", 20L, 20L)).thenReturn(List.of(s));
        when(snapshotMapper.countPageRisk("USER", 10, "ali")).thenReturn(41L);

        PageResult<EntityRiskSnapshot> p = svc.page("user", 10, " ali ", 2, 20);
        assertEquals(41, p.getTotal());
        assertEquals(2, p.getPage());
        assertEquals(1, p.getList().size());
        assertNull(p.getList().get(0).getFactorsJson(), "列表不回传因子 JSON");

        assertThrows(IllegalArgumentException.class, () -> svc.page("DEVICE", null, null, 1, 20));
        // minScore 越界收敛、size 上限 200、page 下限 1
        when(snapshotMapper.countPageRisk(isNull(), eq(100), isNull())).thenReturn(0L);
        svc.page(null, 999, null, 0, 9999);
        verify(snapshotMapper).selectPageRisk(isNull(), eq(100), isNull(), eq(0L), eq(200L));
    }

    @Test
    void detailReturnsExplainOrNull() {
        EntityRiskSnapshot s = new EntityRiskSnapshot();
        s.setEntityType("HOST");
        s.setEntityValue("web-01");
        s.setRiskScore(60);
        s.setFactorsJson("{\"halfLifeHours\":24,\"items\":[{\"type\":\"ALERT\",\"score\":40}]}");
        when(snapshotMapper.selectByEntity("HOST", "web-01")).thenReturn(s);

        Map<String, Object> d = svc.detail("host", "web-01");
        assertNotNull(d);
        assertSame(s, d.get("snapshot"));
        @SuppressWarnings("unchecked")
        Map<String, Object> explain = (Map<String, Object>) d.get("explain");
        assertEquals(24, explain.get("halfLifeHours"));
        assertEquals(1, ((List<?>) explain.get("items")).size());

        assertNull(svc.detail("HOST", "nope"));
        assertThrows(IllegalArgumentException.class, () -> svc.detail("HOST", " "));
        assertThrows(IllegalArgumentException.class, () -> svc.detail("bad", "x"));
    }

    @Test
    void summaryIsNullSafeAndCarriesConfig() {
        Map<String, Object> raw = new LinkedHashMap<>();
        raw.put("total", 5L);
        raw.put("critical", 1L);
        raw.put("high", 2L);
        raw.put("avgScore", 43.5);
        raw.put("maxScore", 85);
        when(snapshotMapper.summary()).thenReturn(raw);
        when(snapshotMapper.countByType()).thenReturn(null);
        when(snapshotMapper.selectLatestCalc()).thenReturn(null);

        Map<String, Object> m = svc.summary();
        assertEquals(5L, m.get("total"));
        assertEquals(1L, m.get("critical"));
        assertEquals(2L, m.get("high"));
        assertEquals(3L, m.get("highAndAbove"));
        assertEquals(0L, m.get("medium"));
        assertEquals(43.5, m.get("avgScore"));
        assertEquals(85L, m.get("maxScore"));
        assertEquals(List.of(), m.get("byType"));
        assertNull(m.get("lastCalcTime"));
        @SuppressWarnings("unchecked")
        Map<String, Object> cfg = (Map<String, Object>) m.get("config");
        assertEquals(true, cfg.get("enabled"));
        assertEquals(24, cfg.get("windowHours"));
    }

    @Test
    void topClampsLimitAndClearsFactors() {
        EntityRiskSnapshot s = new EntityRiskSnapshot();
        s.setFactorsJson("{}");
        when(snapshotMapper.selectTopRisk(null, 50)).thenReturn(List.of(s));
        List<EntityRiskSnapshot> list = svc.top(null, 999);
        assertEquals(1, list.size());
        assertNull(list.get(0).getFactorsJson());
        assertThrows(IllegalArgumentException.class, () -> svc.top("NOPE", 5));
    }

    // ==================== G4 数据范围 ====================

    private void injectScope(com.audit.security.DataScopeHelper.Scope scope) throws Exception {
        com.audit.security.DataScopeHelper helper = mock(com.audit.security.DataScopeHelper.class);
        when(helper.current()).thenReturn(scope);
        java.lang.reflect.Field f = EntityRiskService.class.getDeclaredField("dataScopeHelper");
        f.setAccessible(true);
        f.set(svc, helper);
    }

    @Test
    void pageAndSummaryUseScopedQueriesWhenScopePresent() throws Exception {
        injectScope(new com.audit.security.DataScopeHelper.Scope("SELF", "alice", null, false));
        EntityRiskSnapshot s = new EntityRiskSnapshot();
        s.setEntityType("USER");
        s.setEntityValue("alice");
        when(snapshotMapper.selectPageRiskScoped(null, null, null,
                new com.audit.security.DataScopeHelper.Scope("SELF", "alice", null, false), 0L, 20L))
                .thenReturn(List.of(s));
        when(snapshotMapper.countPageRiskScoped(null, null, null,
                new com.audit.security.DataScopeHelper.Scope("SELF", "alice", null, false))).thenReturn(1L);

        PageResult<EntityRiskSnapshot> p = svc.page(null, null, null, 1, 20);
        assertEquals(1, p.getList().size());
        verify(snapshotMapper, never()).selectPageRisk(any(), any(), any(), anyLong(), anyLong());

        when(snapshotMapper.summaryScoped(any())).thenReturn(Map.of("total", 1, "critical", 0, "high", 0,
                "medium", 0, "low", 1, "avgScore", 25, "maxScore", 25));
        when(snapshotMapper.countByTypeScoped(any())).thenReturn(List.of());
        Map<String, Object> sm = svc.summary();
        assertEquals(1L, ((Number) sm.get("total")).longValue());
        verify(snapshotMapper, never()).summary();
    }

    @Test
    void detailHidesOtherUsersEntityInSelfScope() throws Exception {
        injectScope(new com.audit.security.DataScopeHelper.Scope("SELF", "alice", null, false));
        EntityRiskSnapshot other = new EntityRiskSnapshot();
        other.setEntityType("USER");
        other.setEntityValue("bob");
        when(snapshotMapper.selectByEntity("USER", "bob")).thenReturn(other);
        assertNull(svc.detail("USER", "bob"), "SELF 用户不得查看他人实体风险");

        EntityRiskSnapshot own = new EntityRiskSnapshot();
        own.setEntityType("USER");
        own.setEntityValue("alice");
        when(snapshotMapper.selectByEntity("USER", "alice")).thenReturn(own);
        assertNotNull(svc.detail("USER", "alice"));
    }

}
