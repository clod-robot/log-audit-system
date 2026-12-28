package com.audit.ueba.model;

import com.audit.analyze.DetectionQueryCache;
import com.audit.entity.AuditLog;
import com.audit.entity.UebaModelState;
import com.audit.mapper.AuditLogMapper;
import com.audit.mapper.UebaMapper;
import com.audit.mapper.UebaModelStateMapper;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

/** R3 Peer Group 同伴组模型：训练统计、冷启动、z-score 偏离判定 */
class PeerGroupModelTest {

    private final UebaMapper uebaMapper = mock(UebaMapper.class);
    private final AuditLogMapper auditLogMapper = mock(AuditLogMapper.class);
    private final UebaModelStateMapper stateMapper = mock(UebaModelStateMapper.class);
    private final PeerGroupModel model = new PeerGroupModel(uebaMapper, auditLogMapper, stateMapper, noCache());

    /** 模型单测关注模型逻辑：缓存关闭，保证每次检测都回源 mapper */
    private static DetectionQueryCache noCache() {
        DetectionQueryCache c = new DetectionQueryCache();
        c.setEnabled(false);
        return c;
    }

    private static Map<String, Object> row(String k, String d, long c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("k", k);
        m.put("d", d);
        m.put("c", c);
        return m;
    }

    @Test
    void trainComputesPeerMeanAndStd() {
        List<Map<String, Object>> rows = List.of(
                row("alice", "2026-12-01", 10), row("alice", "2026-12-02", 10), row("alice", "2026-12-03", 10),
                row("bob", "2026-12-01", 20), row("bob", "2026-12-02", 20), row("bob", "2026-12-03", 20),
                row("carol", "2026-12-01", 30), row("carol", "2026-12-02", 30), row("carol", "2026-12-03", 30),
                row("dave", "2026-12-01", 40), row("dave", "2026-12-02", 40), row("dave", "2026-12-03", 40));
        LocalDateTime from = LocalDateTime.of(2026, 12, 1, 0, 0);
        LocalDateTime to = LocalDateTime.of(2026, 12, 15, 0, 0);
        when(uebaMapper.userDailyCounts(from, to)).thenReturn(rows);

        Map<String, Object> params = model.defaultParams();
        params.put("minUsers", 4);
        BehaviorModel.TrainResult r = model.train(from, to, params);

        assertTrue(r.ready());
        assertEquals(4, r.sampleCount());
        assertEquals(1, r.states().size());
        UebaModelState s = r.states().get(0);
        assertEquals("PEER_GROUP", s.getModelCode());
        assertEquals("GROUP", s.getEntityType());
        assertEquals("ALL_USERS", s.getEntityValue());
        assertEquals("daily_count", s.getFeature());
        assertEquals("", s.getBucket());
        assertEquals(25.0, s.getStatMean(), 1e-9);
        assertEquals(125.0, s.getStatVar(), 1e-9, "总体方差");
        assertEquals(4L, s.getSampleCount());
        assertNotNull(s.getId());
        assertEquals(0L, s.getDeleted());
        verifyNoInteractions(stateMapper);
    }

    @Test
    void trainColdStartWhenTooFewUsers() {
        when(uebaMapper.userDailyCounts(any(), any())).thenReturn(List.of(
                row("alice", "2026-12-01", 10), row("alice", "2026-12-02", 10), row("alice", "2026-12-03", 10),
                row("bob", "2026-12-01", 20), row("bob", "2026-12-02", 20), row("bob", "2026-12-03", 20)));
        BehaviorModel.TrainResult r = model.train(LocalDateTime.now().minusDays(14), LocalDateTime.now(),
                model.defaultParams());
        assertFalse(r.ready(), "默认 minUsers=20，2 个用户不足");
        assertEquals(2, r.sampleCount());
        assertTrue(r.remark().contains("冷启动"));

        when(uebaMapper.userDailyCounts(any(), any())).thenReturn(List.of());
        BehaviorModel.TrainResult empty = model.train(LocalDateTime.now().minusDays(14), LocalDateTime.now(),
                model.defaultParams());
        assertFalse(empty.ready());
        assertTrue(empty.states().isEmpty());
        assertEquals(0, empty.sampleCount());
    }

    @Test
    void trainExcludesUsersWithTooFewDaysAndZeroVarianceIsNotReady() {
        when(uebaMapper.userDailyCounts(any(), any())).thenReturn(List.of(
                row("alice", "2026-12-01", 10), row("alice", "2026-12-02", 10), // 2 天 < minDaysPerUser 3
                row("bob", "2026-12-01", 20), row("bob", "2026-12-02", 20), row("bob", "2026-12-03", 20),
                row("carol", "2026-12-01", 20), row("carol", "2026-12-02", 20), row("carol", "2026-12-03", 20),
                row("dave", "2026-12-01", 20), row("dave", "2026-12-02", 20), row("dave", "2026-12-03", 20)));
        Map<String, Object> params = model.defaultParams();
        params.put("minUsers", 3);
        BehaviorModel.TrainResult r = model.train(LocalDateTime.now().minusDays(14), LocalDateTime.now(), params);

        assertEquals(3, r.sampleCount(), "alice 被排除");
        assertEquals(20.0, r.states().get(0).getStatMean(), 1e-9);
        assertEquals(0.0, r.states().get(0).getStatVar(), 1e-9);
        assertFalse(r.ready(), "同伴组标准差为 0 时无法判定偏离，视为未就绪");
    }

    @Test
    void detectHighActivityTriggersSignal() {
        UebaModelState st = new UebaModelState();
        st.setStatMean(20.0);
        st.setStatVar(9.0);       // std = 3
        st.setSampleCount(10L);
        when(stateMapper.selectOne("PEER_GROUP", "GROUP", "ALL_USERS", "daily_count", "")).thenReturn(st);
        LocalDateTime t = LocalDateTime.of(2026, 12, 21, 12, 0);
        when(auditLogMapper.countByUserSince("alice", t.minusHours(24))).thenReturn(35L);

        AuditLog log = new AuditLog();
        log.setUserName("alice");
        log.setLogTime(t);
        Map<String, Object> params = model.defaultParams();
        params.put("minUsers", 2);

        List<BehaviorSignal> sigs = model.detect(log, params);
        assertEquals(1, sigs.size());
        BehaviorSignal s = sigs.get(0);
        assertEquals("PEER_GROUP", s.dimension());
        assertEquals("USER", s.subjectType());
        assertEquals("alice", s.subjectKey());
        assertEquals("同伴组偏离-操作量", s.anomalyType());
        assertEquals(76, s.deviationScore(), "60 + (5-3)*8");
        assertTrue(s.actualValue().contains("35"));
        assertTrue(s.expectedValue().contains("20.0"));
        assertEquals(5.0, s.detail().get("z"));
        assertEquals(35L, s.detail().get("count"));
    }

    @Test
    void detectRespectsThresholdsAndColdStart() {
        AuditLog log = new AuditLog();
        log.setUserName("alice");
        log.setLogTime(LocalDateTime.of(2026, 12, 21, 12, 0));
        Map<String, Object> params = model.defaultParams();
        params.put("minUsers", 2);

        UebaModelState st = new UebaModelState();
        st.setStatMean(1.0);
        st.setStatVar(1.0);
        st.setSampleCount(10L);
        when(stateMapper.selectOne(any(), any(), any(), any(), any())).thenReturn(st);
        when(auditLogMapper.countByUserSince(eq("alice"), any())).thenReturn(9L);
        assertTrue(model.detect(log, params).isEmpty(), "z 很高但绝对量低于 minDailyCount=10");

        st.setStatMean(20.0);
        st.setStatVar(9.0);
        when(auditLogMapper.countByUserSince(eq("alice"), any())).thenReturn(25L);
        assertTrue(model.detect(log, params).isEmpty(), "z=1.67 未超过阈值 3");

        when(auditLogMapper.countByUserSince(eq("alice"), any())).thenReturn(35L);
        st.setSampleCount(1L);
        assertTrue(model.detect(log, params).isEmpty(), "同伴组用户数不足 minUsers");

        st.setSampleCount(10L);
        st.setStatVar(0.0);
        assertTrue(model.detect(log, params).isEmpty(), "方差为 0 不判定");

        when(stateMapper.selectOne(any(), any(), any(), any(), any())).thenReturn(null);
        assertTrue(model.detect(log, params).isEmpty(), "未训练无状态");

        AuditLog noUser = new AuditLog();
        assertTrue(model.detect(noUser, params).isEmpty());
        assertTrue(model.detect(null, params).isEmpty());
    }
}
