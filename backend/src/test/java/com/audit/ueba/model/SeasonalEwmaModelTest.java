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
import static org.mockito.Mockito.*;

/** R3 时序季节基线 EWMA：训练递推、按小时分桶、偏离检测与方差下限平滑 */
class SeasonalEwmaModelTest {

    private final UebaMapper uebaMapper = mock(UebaMapper.class);
    private final AuditLogMapper auditLogMapper = mock(AuditLogMapper.class);
    private final UebaModelStateMapper stateMapper = mock(UebaModelStateMapper.class);
    private final SeasonalEwmaModel model = new SeasonalEwmaModel(uebaMapper, auditLogMapper, stateMapper, noCache());

    /** 模型单测关注模型逻辑：缓存关闭，保证每次检测都回源 mapper */
    private static DetectionQueryCache noCache() {
        DetectionQueryCache c = new DetectionQueryCache();
        c.setEnabled(false);
        return c;
    }

    private static Map<String, Object> row(String k, int h, String d, long c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("k", k);
        m.put("h", h);
        m.put("d", d);
        m.put("c", c);
        return m;
    }

    @Test
    void trainComputesEwmaPerUserHour() {
        // 乱序输入：应按日期升序做 EWMA；alpha=0.5
        // x: 10 -> mean 10, var 0
        // 20: diff 10, mean 15, var 0.5*(0+0.5*100)=25
        // 30: diff 15, mean 22.5, var 0.5*(25+0.5*225)=68.75
        when(uebaMapper.userHourlyDailyCounts(any(), any())).thenReturn(List.of(
                row("alice", 9, "2026-12-03", 30),
                row("alice", 9, "2026-12-01", 10),
                row("alice", 9, "2026-12-02", 20),
                row("alice", 10, "2026-12-01", 5),
                row("alice", 10, "2026-12-02", 7),
                row("bob", 99, "2026-12-01", 100),      // 非法小时忽略
                row(" ", 9, "2026-12-01", 100)));      // 空用户忽略

        Map<String, Object> params = model.defaultParams();
        params.put("alpha", 0.5);
        params.put("minSamples", 3);
        BehaviorModel.TrainResult r = model.train(LocalDateTime.of(2026, 12, 1, 0, 0),
                LocalDateTime.of(2026, 12, 15, 0, 0), params);

        assertTrue(r.ready());
        assertEquals(2, r.sampleCount(), "状态桶数");
        assertEquals(2, r.states().size());

        UebaModelState hour9 = r.states().stream().filter(s -> "9".equals(s.getBucket())).findFirst().orElseThrow();
        assertEquals("SEASONAL_EWMA", hour9.getModelCode());
        assertEquals("USER", hour9.getEntityType());
        assertEquals("alice", hour9.getEntityValue());
        assertEquals("hourly_count", hour9.getFeature());
        assertEquals(22.5, hour9.getStatMean(), 1e-9);
        assertEquals(68.75, hour9.getStatVar(), 1e-9);
        assertEquals(3L, hour9.getSampleCount());

        UebaModelState hour10 = r.states().stream().filter(s -> "10".equals(s.getBucket())).findFirst().orElseThrow();
        // x: 5 -> 7 (alpha 0.5): mean 6, var 0.5*(0+0.5*4)=1
        assertEquals(6.0, hour10.getStatMean(), 1e-9);
        assertEquals(1.0, hour10.getStatVar(), 1e-9);
        assertEquals(2L, hour10.getSampleCount());
        verifyNoInteractions(stateMapper);
    }

    @Test
    void trainColdStartWhenNoBucketHasEnoughDays() {
        when(uebaMapper.userHourlyDailyCounts(any(), any())).thenReturn(List.of(
                row("alice", 9, "2026-12-01", 10),
                row("alice", 9, "2026-12-02", 20),
                row("alice", 9, "2026-12-03", 30)));
        // 默认 minSamples=7，仅 3 天
        BehaviorModel.TrainResult r = model.train(LocalDateTime.now().minusDays(14), LocalDateTime.now(),
                model.defaultParams());
        assertFalse(r.ready());
        assertTrue(r.remark().contains("冷启动"));
        assertEquals(1, r.states().size());
        assertEquals(3L, r.states().get(0).getSampleCount());

        when(uebaMapper.userHourlyDailyCounts(any(), any())).thenReturn(List.of());
        BehaviorModel.TrainResult empty = model.train(LocalDateTime.now().minusDays(14), LocalDateTime.now(),
                model.defaultParams());
        assertFalse(empty.ready());
        assertTrue(empty.states().isEmpty());

        // 非法 alpha 回退 0.3
        when(uebaMapper.userHourlyDailyCounts(any(), any())).thenReturn(List.of(
                row("alice", 9, "2026-12-01", 10), row("alice", 9, "2026-12-02", 20)));
        Map<String, Object> p = model.defaultParams();
        p.put("alpha", 5.0);
        p.put("minSamples", 2);
        BehaviorModel.TrainResult fixed = model.train(LocalDateTime.now().minusDays(14), LocalDateTime.now(), p);
        // mean = 10 + 0.3*10 = 13
        assertEquals(13.0, fixed.states().get(0).getStatMean(), 1e-9);
    }

    @Test
    void detectDeviationInCurrentHour() {
        UebaModelState st = new UebaModelState();
        st.setStatMean(10.0);
        st.setStatVar(4.0); // std = 2
        st.setSampleCount(10L);
        when(stateMapper.selectOne("SEASONAL_EWMA", "USER", "alice", "hourly_count", "14")).thenReturn(st);
        LocalDateTime hourStart = LocalDateTime.of(2026, 12, 21, 14, 0);
        when(auditLogMapper.countByUserSince("alice", hourStart)).thenReturn(25L);

        AuditLog log = new AuditLog();
        log.setUserName("alice");
        log.setLogTime(LocalDateTime.of(2026, 12, 21, 14, 30));

        List<BehaviorSignal> sigs = model.detect(log, model.defaultParams());
        assertEquals(1, sigs.size());
        BehaviorSignal s = sigs.get(0);
        assertEquals("SEASONAL_EWMA", s.dimension());
        assertEquals("USER", s.subjectType());
        assertEquals("alice", s.subjectKey());
        assertEquals("时序基线偏离-小时操作量", s.anomalyType());
        assertEquals(96, s.deviationScore(), "60 + (7.5-3)*8");
        assertEquals("小时 14 点 25 条", s.actualValue());
        assertTrue(s.expectedValue().contains("10.0"));
        assertTrue(s.expectedValue().contains("2.0"));
        assertEquals(14, s.detail().get("hour"));
        assertEquals(25L, s.detail().get("value"));
        assertEquals(7.5, s.detail().get("z"));
    }

    @Test
    void detectAppliesVarianceFloorAndSkipConditions() {
        AuditLog log = new AuditLog();
        log.setUserName("alice");
        log.setLogTime(LocalDateTime.of(2026, 12, 21, 14, 5));
        Map<String, Object> params = model.defaultParams();

        UebaModelState st = new UebaModelState();
        st.setStatMean(10.0);
        st.setStatVar(0.0);
        st.setSampleCount(10L);
        when(stateMapper.selectOne(any(), any(), any(), any(), any())).thenReturn(st);

        // 方差为 0 时 std 下限 = max(1, 10*0.1)=1；count=12 -> z=2 未超阈值
        when(auditLogMapper.countByUserSince(eq("alice"), any())).thenReturn(12L);
        assertTrue(model.detect(log, params).isEmpty());

        // count=25 -> z=15 -> 分数上限 100
        when(auditLogMapper.countByUserSince(eq("alice"), any())).thenReturn(25L);
        List<BehaviorSignal> sigs = model.detect(log, params);
        assertEquals(1, sigs.size());
        assertEquals(100, sigs.get(0).deviationScore());

        // 样本天数不足 minSamples=7
        st.setSampleCount(3L);
        assertTrue(model.detect(log, params).isEmpty());

        // 未训练
        when(stateMapper.selectOne(any(), any(), any(), any(), any())).thenReturn(null);
        st.setSampleCount(10L);
        assertTrue(model.detect(log, params).isEmpty());

        assertTrue(model.detect(null, params).isEmpty());
        AuditLog noUser = new AuditLog();
        noUser.setLogTime(LocalDateTime.now());
        assertTrue(model.detect(noUser, params).isEmpty());

        // 低于 minCount=3 不告警
        when(stateMapper.selectOne(any(), any(), any(), any(), any())).thenReturn(st);
        st.setStatMean(0.0);
        st.setStatVar(0.0);
        when(auditLogMapper.countByUserSince(eq("alice"), any())).thenReturn(2L);
        assertTrue(model.detect(log, params).isEmpty());
    }
}
