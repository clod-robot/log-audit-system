package com.audit.ueba.model;

import com.audit.analyze.DetectionQueryCache;
import com.audit.entity.AuditLog;
import com.audit.entity.UebaModelState;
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

/** R3 稀有进程/端口组合：训练统计、稀有判定、未知主机跳过、进程名提取 */
class RareComboModelTest {

    private final UebaMapper uebaMapper = mock(UebaMapper.class);
    private final UebaModelStateMapper stateMapper = mock(UebaModelStateMapper.class);
    private final RareComboModel model = new RareComboModel(uebaMapper, stateMapper, noCache());

    /** 模型单测关注模型逻辑：缓存关闭，保证每次检测都回源 mapper */
    private static DetectionQueryCache noCache() {
        DetectionQueryCache c = new DetectionQueryCache();
        c.setEnabled(false);
        return c;
    }

    private static Map<String, Object> row(String a, String b, long c) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("a", a);
        m.put("b", b);
        m.put("c", c);
        return m;
    }

    private static UebaModelState st(double count, double total) {
        UebaModelState s = new UebaModelState();
        s.setStatMean(count);
        s.setStatVar(total);
        return s;
    }

    @Test
    void trainBuildsProcessAndPortStatesWithHostTotals() {
        when(uebaMapper.hostProcessCounts(any(), any())).thenReturn(List.of(
                row("srv1", "nginx", 60), row("srv1", "rare-proc", 2)));
        when(uebaMapper.hostPortCounts(any(), any())).thenReturn(List.of(
                row("srv1", "443", 1000), row("srv1", "4444", 1)));

        // 默认 minStates=20，4 条状态不足 -> 冷启动
        BehaviorModel.TrainResult cold = model.train(LocalDateTime.now().minusDays(14), LocalDateTime.now(),
                model.defaultParams());
        assertEquals(4, cold.states().size());
        assertFalse(cold.ready());
        assertTrue(cold.remark().contains("冷启动"));

        Map<String, Object> params = model.defaultParams();
        params.put("minStates", 4);
        BehaviorModel.TrainResult r = model.train(LocalDateTime.of(2026, 12, 1, 0, 0),
                LocalDateTime.of(2026, 12, 15, 0, 0), params);
        assertTrue(r.ready());
        assertEquals(4, r.sampleCount());

        UebaModelState port = r.states().stream().filter(s -> "PORT".equals(s.getFeature())
                && "4444".equals(s.getBucket())).findFirst().orElseThrow();
        assertEquals("RARE_COMBO", port.getModelCode());
        assertEquals("HOST", port.getEntityType());
        assertEquals("srv1", port.getEntityValue());
        assertEquals(1.0, port.getStatMean(), 1e-9, "出现次数");
        assertEquals(1001.0, port.getStatVar(), 1e-9, "主机总量 = 1000 + 1");
        assertEquals(1L, port.getSampleCount());

        UebaModelState proc = r.states().stream().filter(s -> "PROCESS".equals(s.getFeature())
                && "rare-proc".equals(s.getBucket())).findFirst().orElseThrow();
        assertEquals(2.0, proc.getStatMean(), 1e-9);
        assertEquals(62.0, proc.getStatVar(), 1e-9);
        assertEquals(2L, proc.getSampleCount());
        verifyNoInteractions(stateMapper);
    }

    @Test
    void detectRareProcessAndUnseenPort() {
        when(stateMapper.countByEntity("RARE_COMBO", "HOST", "srv1")).thenReturn(1L);
        when(stateMapper.selectOne("RARE_COMBO", "HOST", "srv1", "PROCESS", "rare-proc"))
                .thenReturn(st(2.0, 1000.0));   // 2/1000 = 0.2% < 0.5%，次数 2 <= 5，总量 1000 >= 50
        when(stateMapper.selectOne("RARE_COMBO", "HOST", "srv1", "PORT", "4444")).thenReturn(null);

        AuditLog log = new AuditLog();
        log.setHostName("srv1");
        log.setDestPort(4444);
        log.setEventName("x");
        log.setExtraJson("{\"process\":\"rare-proc\"}");
        log.setLogTime(LocalDateTime.of(2026, 12, 21, 10, 0));

        List<BehaviorSignal> sigs = model.detect(log, model.defaultParams());
        assertEquals(2, sigs.size());

        BehaviorSignal proc = sigs.get(0);
        assertEquals("RARE_COMBO", proc.dimension());
        assertEquals("ASSET", proc.subjectType());
        assertEquals("srv1", proc.subjectKey());
        assertEquals("稀有进程组合", proc.anomalyType());
        assertEquals(55, proc.deviationScore());
        assertEquals("srv1 / rare-proc", proc.actualValue());
        assertTrue(proc.expectedValue().contains("历史出现 2 次 / 该主机共 1000 条"));
        assertEquals("PROCESS", proc.detail().get("feature"));
        assertEquals("rare-proc", proc.detail().get("item"));
        assertEquals(2.0, proc.detail().get("historyCount"));
        assertEquals(1000.0, proc.detail().get("hostTotal"));

        BehaviorSignal port = sigs.get(1);
        assertEquals("稀有端口组合", port.anomalyType());
        assertEquals(50, port.deviationScore());
        assertEquals("srv1 / 4444", port.actualValue());
        assertTrue(port.expectedValue().contains("该主机历史基线未见此端口"));
        assertEquals("PORT", port.detail().get("feature"));
        assertNull(port.detail().get("historyCount"));
    }

    @Test
    void commonCombinationsDoNotSignal() {
        when(stateMapper.countByEntity("RARE_COMBO", "HOST", "srv1")).thenReturn(2L);
        when(stateMapper.selectOne("RARE_COMBO", "HOST", "srv1", "PROCESS", "nginx")).thenReturn(st(600.0, 1000.0));
        when(stateMapper.selectOne("RARE_COMBO", "HOST", "srv1", "PORT", "443")).thenReturn(st(1000.0, 1000.0));

        AuditLog log = new AuditLog();
        log.setHostName("srv1");
        log.setDestPort(443);
        log.setExtraJson("{\"process\":\"nginx\"}");
        assertTrue(model.detect(log, model.defaultParams()).isEmpty());

        // 次数少但占比不低（1/100 = 1% >= 0.5%）-> 不算稀有
        when(stateMapper.selectOne("RARE_COMBO", "HOST", "srv1", "PORT", "8443")).thenReturn(st(1.0, 100.0));
        AuditLog rarePort = new AuditLog();
        rarePort.setHostName("srv1");
        rarePort.setDestPort(8443);
        assertTrue(model.detect(rarePort, model.defaultParams()).isEmpty());

        // 总量不足 minHostTotal=50 -> 不算稀有
        when(stateMapper.selectOne("RARE_COMBO", "HOST", "srv1", "PORT", "9443")).thenReturn(st(1.0, 40.0));
        AuditLog smallHost = new AuditLog();
        smallHost.setHostName("srv1");
        smallHost.setDestPort(9443);
        assertTrue(model.detect(smallHost, model.defaultParams()).isEmpty());
    }

    @Test
    void unknownHostIsSkipped() {
        when(stateMapper.countByEntity("RARE_COMBO", "HOST", "new-srv")).thenReturn(0L);
        AuditLog log = new AuditLog();
        log.setHostName("new-srv");
        log.setDestPort(4444);
        log.setExtraJson("{\"process\":\"x\"}");
        assertTrue(model.detect(log, model.defaultParams()).isEmpty());
        verify(stateMapper, never()).selectOne(any(), any(), any(), any(), any());

        assertTrue(model.detect(null, model.defaultParams()).isEmpty());
        AuditLog noHost = new AuditLog();
        noHost.setDestPort(80);
        assertTrue(model.detect(noHost, model.defaultParams()).isEmpty());
    }

    @Test
    void processNameExtractionPrecedenceAndInvalidJsonFallback() {
        when(stateMapper.countByEntity("RARE_COMBO", "HOST", "srv1")).thenReturn(1L);
        when(stateMapper.selectOne(any(), any(), any(), any(), any())).thenReturn(null);

        // 非法 JSON：回退 eventName
        AuditLog bad = new AuditLog();
        bad.setHostName("srv1");
        bad.setEventName("sshd");
        bad.setExtraJson("{not-json");
        List<BehaviorSignal> s1 = model.detect(bad, model.defaultParams());
        assertEquals(1, s1.size());
        assertEquals("srv1 / sshd", s1.get(0).actualValue());

        // processName 优先于 process_name / image
        AuditLog named = new AuditLog();
        named.setHostName("srv1");
        named.setEventName("fallback");
        named.setExtraJson("{\"image\":\"C:\\\\x.exe\",\"process_name\":\"cmd.exe\",\"processName\":\"powershell.exe\"}");
        List<BehaviorSignal> s2 = model.detect(named, model.defaultParams());
        assertEquals(1, s2.size());
        assertEquals("srv1 / powershell.exe", s2.get(0).actualValue());

        // process 为空白时继续回退到 process_name
        AuditLog blank = new AuditLog();
        blank.setHostName("srv1");
        blank.setEventName("fallback");
        blank.setExtraJson("{\"process\":\"   \",\"process_name\":\"bash\"}");
        List<BehaviorSignal> s3 = model.detect(blank, model.defaultParams());
        assertEquals(1, s3.size());
        assertEquals("srv1 / bash", s3.get(0).actualValue());

        // 无进程无事件 -> 无进程信号
        AuditLog none = new AuditLog();
        none.setHostName("srv1");
        assertTrue(model.detect(none, model.defaultParams()).isEmpty());
    }
}
