package com.audit.ueba.model;

import com.audit.analyze.DetectionQueryCache;
import com.audit.entity.AuditLog;
import com.audit.entity.UebaModelState;
import com.audit.mapper.UebaMapper;
import com.audit.mapper.UebaModelStateMapper;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** R3 First-Seen 关系模型：训练关系对、首次出现信号、在线学习避免重复触发 */
class FirstSeenModelTest {

    private final UebaMapper uebaMapper = mock(UebaMapper.class);
    private final UebaModelStateMapper stateMapper = mock(UebaModelStateMapper.class);
    private final FirstSeenModel model = new FirstSeenModel(uebaMapper, stateMapper, noCache());

    /** 模型单测关注模型逻辑：缓存关闭，保证每次检测都回源 mapper */
    private static DetectionQueryCache noCache() {
        DetectionQueryCache c = new DetectionQueryCache();
        c.setEnabled(false);
        return c;
    }

    private static Map<String, Object> pair(String a, String b, String firstTime, long c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("a", a);
        m.put("b", b);
        m.put("first_time", firstTime);
        m.put("c", c);
        return m;
    }

    @Test
    void trainBuildsHostAndIpPairStates() {
        when(uebaMapper.userHostPairs(any(), any())).thenReturn(List.of(
                pair("alice", "web-01", "2026-12-01 10:00:00", 5),
                pair("bob", "web-02", "2026-12-02T08:30:00", 3)));
        when(uebaMapper.userIpPairs(any(), any())).thenReturn(List.of(
                pair("alice", "10.0.0.9", "2026-12-01 10:00:00", 4)));

        // 默认 minPairs=20，3 条关系不足 -> 冷启动
        BehaviorModel.TrainResult cold = model.train(LocalDateTime.now().minusDays(14), LocalDateTime.now(),
                model.defaultParams());
        assertEquals(3, cold.sampleCount());
        assertEquals(3, cold.states().size());
        assertFalse(cold.ready());
        assertTrue(cold.remark().contains("冷启动"));

        Map<String, Object> params = model.defaultParams();
        params.put("minPairs", 3);
        BehaviorModel.TrainResult r = model.train(LocalDateTime.of(2026, 12, 1, 0, 0),
                LocalDateTime.of(2026, 12, 15, 0, 0), params);
        assertTrue(r.ready());
        assertEquals(3, r.sampleCount());

        UebaModelState host = r.states().stream().filter(s -> "LOGIN_HOST".equals(s.getFeature())
                && "alice".equals(s.getEntityValue())).findFirst().orElseThrow();
        assertEquals("FIRST_SEEN", host.getModelCode());
        assertEquals("USER", host.getEntityType());
        assertEquals("web-01", host.getBucket());
        assertEquals(5.0, host.getStatMean(), 1e-9);
        assertEquals(5L, host.getSampleCount());
        assertEquals(LocalDateTime.of(2026, 12, 1, 10, 0), host.getLastTime());
        assertTrue(host.getStateJson().contains("\"firstTime\":\"2026-12-01T10:00\""));

        UebaModelState ip = r.states().stream().filter(s -> "LOGIN_IP".equals(s.getFeature())).findFirst().orElseThrow();
        assertEquals("alice", ip.getEntityValue());
        assertEquals("10.0.0.9", ip.getBucket());
        assertEquals(4L, ip.getSampleCount());

        // 空值行忽略
        when(uebaMapper.userHostPairs(any(), any())).thenReturn(List.of(pair("alice", " ", "2026-12-01 10:00:00", 1)));
        when(uebaMapper.userIpPairs(any(), any())).thenReturn(null);
        BehaviorModel.TrainResult empty = model.train(LocalDateTime.now().minusDays(14), LocalDateTime.now(),
                model.defaultParams());
        assertTrue(empty.states().isEmpty());
    }

    @Test
    void detectNewHostAndIpEmitsSignalsAndLearnsPairs() {
        when(stateMapper.selectOne(any(), any(), any(), any(), any())).thenReturn(null);
        AuditLog log = new AuditLog();
        log.setUserName("alice");
        log.setHostName("web-01");
        log.setSourceIp("10.0.0.9");
        log.setLogTime(LocalDateTime.of(2026, 12, 21, 9, 0));

        List<BehaviorSignal> sigs = model.detect(log, model.defaultParams());
        assertEquals(2, sigs.size());

        BehaviorSignal host = sigs.get(0);
        assertEquals("FIRST_SEEN", host.dimension());
        assertEquals("USER", host.subjectType());
        assertEquals("alice", host.subjectKey());
        assertEquals("首次登录主机", host.anomalyType());
        assertEquals(65, host.deviationScore());
        assertEquals("主机 web-01", host.actualValue());
        assertEquals("该用户历史基线未见此主机", host.expectedValue());
        assertEquals("web-01", host.detail().get("host"));
        assertEquals("LOGIN_HOST", host.detail().get("pairType"));
        assertEquals(true, host.detail().get("firstSeen"));

        BehaviorSignal ip = sigs.get(1);
        assertEquals("首次使用来源IP", ip.anomalyType());
        assertEquals(60, ip.deviationScore());
        assertEquals("来源IP 10.0.0.9", ip.actualValue());
        assertEquals("10.0.0.9", ip.detail().get("sourceIp"));

        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<UebaModelState>> cap = ArgumentCaptor.forClass(List.class);
        verify(stateMapper, times(2)).batchUpsert(cap.capture());
        UebaModelState learnedHost = cap.getAllValues().get(0).get(0);
        assertEquals("FIRST_SEEN", learnedHost.getModelCode());
        assertEquals("USER", learnedHost.getEntityType());
        assertEquals("alice", learnedHost.getEntityValue());
        assertEquals("LOGIN_HOST", learnedHost.getFeature());
        assertEquals("web-01", learnedHost.getBucket());
        assertEquals(1L, learnedHost.getSampleCount());
        assertEquals(1.0, learnedHost.getStatMean(), 1e-9);
        assertEquals(0L, learnedHost.getDeleted());
        assertNotNull(learnedHost.getId());
        assertTrue(learnedHost.getStateJson().contains("online"));
        UebaModelState learnedIp = cap.getAllValues().get(1).get(0);
        assertEquals("LOGIN_IP", learnedIp.getFeature());
        assertEquals("10.0.0.9", learnedIp.getBucket());
    }

    @Test
    void knownPairDoesNotSignalOrRewriteState() {
        UebaModelState existing = new UebaModelState();
        existing.setBucket("web-01");
        when(stateMapper.selectOne("FIRST_SEEN", "USER", "alice", "LOGIN_HOST", "web-01")).thenReturn(existing);
        when(stateMapper.selectOne("FIRST_SEEN", "USER", "alice", "LOGIN_IP", "10.0.0.9")).thenReturn(null);

        AuditLog log = new AuditLog();
        log.setUserName("alice");
        log.setHostName("web-01");
        log.setSourceIp("10.0.0.9");
        log.setLogTime(LocalDateTime.of(2026, 12, 21, 9, 0));

        List<BehaviorSignal> sigs = model.detect(log, model.defaultParams());
        assertEquals(1, sigs.size());
        assertEquals("首次使用来源IP", sigs.get(0).anomalyType());
        verify(stateMapper, times(1)).batchUpsert(anyList());

        // 仅主机、无来源 IP：命中已知主机 -> 无信号且不学习
        reset(stateMapper);
        when(stateMapper.selectOne(any(), any(), any(), any(), any())).thenReturn(existing);
        AuditLog hostOnly = new AuditLog();
        hostOnly.setUserName("alice");
        hostOnly.setHostName("web-01");
        assertTrue(model.detect(hostOnly, model.defaultParams()).isEmpty());
        verify(stateMapper, never()).batchUpsert(anyList());
    }

    @Test
    void skipsWhenNoUserOrNullLog() {
        assertTrue(model.detect(null, model.defaultParams()).isEmpty());
        AuditLog noUser = new AuditLog();
        noUser.setHostName("web-01");
        noUser.setSourceIp("10.0.0.9");
        assertTrue(model.detect(noUser, model.defaultParams()).isEmpty());
        verifyNoInteractions(stateMapper);
    }
}
