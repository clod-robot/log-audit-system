package com.audit.ueba;

import com.audit.common.PageResult;
import com.audit.concurrent.ThreadPoolManager;
import com.audit.entity.AuditLog;
import com.audit.entity.BehaviorAnomaly;
import com.audit.entity.UebaModel;
import com.audit.entity.UebaModelState;
import com.audit.mapper.BehaviorAnomalyMapper;
import com.audit.mapper.UebaModelMapper;
import com.audit.mapper.UebaModelStateMapper;
import com.audit.ueba.model.BehaviorModel;
import com.audit.ueba.model.BehaviorModel.TrainResult;
import com.audit.ueba.model.BehaviorSignal;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiFunction;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** R3 UEBA 模型编排：训练落库/冷启动/失败隔离、实时检测去重、模型启停与状态分页 */
class UebaModelServiceTest {

    static class TestModel implements BehaviorModel {
        final String code;
        final Map<String, Object> defaults = new LinkedHashMap<>();
        Function<Map<String, Object>, TrainResult> trainer;
        BiFunction<AuditLog, Map<String, Object>, List<BehaviorSignal>> detector;
        Map<String, Object> lastParams;
        int detectCalls;
        AuditLog lastDetectLog;

        TestModel(String code) {
            this.code = code;
        }

        @Override public String code() { return code; }
        @Override public String name() { return "测试模型-" + code; }
        @Override public String type() { return code; }
        @Override public Map<String, Object> defaultParams() { return new LinkedHashMap<>(defaults); }

        @Override
        public TrainResult train(LocalDateTime from, LocalDateTime to, Map<String, Object> params) {
            this.lastParams = params;
            return trainer == null ? new TrainResult(List.of(), 0, false, "未配置") : trainer.apply(params);
        }

        @Override
        public List<BehaviorSignal> detect(AuditLog log, Map<String, Object> params) {
            detectCalls++;
            lastDetectLog = log;
            return detector == null ? List.of() : detector.apply(log, params);
        }
    }

    private UebaModelMapper modelMapper;
    private UebaModelStateMapper stateMapper;
    private BehaviorAnomalyMapper anomalyMapper;
    private ThreadPoolManager poolManager;
    private ExecutorService alertPool;
    private ValueOperations<String, Object> valueOps;
    private UebaProperties props;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        modelMapper = mock(UebaModelMapper.class);
        stateMapper = mock(UebaModelStateMapper.class);
        anomalyMapper = mock(BehaviorAnomalyMapper.class);
        poolManager = mock(ThreadPoolManager.class);
        alertPool = mock(ExecutorService.class);
        when(poolManager.getAlertPool()).thenReturn(alertPool);
        RedisTemplate<String, Object> redis = mock(RedisTemplate.class);
        valueOps = mock(ValueOperations.class);
        when(redis.opsForValue()).thenReturn(valueOps);
        when(valueOps.setIfAbsent(anyString(), any(), anyLong(), any(TimeUnit.class))).thenReturn(true);
        this.redis = redis;
        props = new UebaProperties();
    }

    private RedisTemplate<String, Object> redis;

    private UebaModelService service(BehaviorModel... models) {
        UebaModelService svc = new UebaModelService(List.of(models), modelMapper, stateMapper,
                anomalyMapper, redis, poolManager, props);
        svc.init();
        return svc;
    }

    private static UebaModelState state(String code) {
        UebaModelState s = new UebaModelState();
        s.setId(1L);
        s.setModelCode(code);
        s.setEntityType("USER");
        s.setEntityValue("alice");
        s.setFeature("f");
        s.setBucket("b");
        return s;
    }

    private static UebaModel row(long id, String code, int enabled, String status, int version, String params) {
        UebaModel m = new UebaModel();
        m.setId(id);
        m.setModelCode(code);
        m.setModelName("n-" + code);
        m.setEnabled(enabled);
        m.setStatus(status);
        m.setVersion(version);
        m.setParamsJson(params);
        return m;
    }

    @Test
    void modelCodesSortedAndTrainMarksReadyOrColdStart() {
        TestModel ready = new TestModel("READY_MODEL");
        ready.trainer = p -> new TrainResult(List.of(state("READY_MODEL"), state("READY_MODEL")), 30, true, "ok");
        TestModel cold = new TestModel("COLD_MODEL");
        cold.trainer = p -> new TrainResult(List.of(state("COLD_MODEL")), 5, true, "样本少");
        TestModel inner = new TestModel("INNER_COLD");
        inner.trainer = p -> new TrainResult(List.of(state("INNER_COLD")), 100, false, "活跃用户不足");

        AtomicLong seq = new AtomicLong(100);
        when(modelMapper.selectByCode(anyString())).thenReturn(null);
        when(modelMapper.insert(any(UebaModel.class))).thenAnswer(inv -> {
            UebaModel m = inv.getArgument(0);
            m.setId(seq.getAndIncrement());
            return 1;
        });
        when(modelMapper.selectAllOrdered()).thenReturn(List.of());

        UebaModelService svc = service(ready, cold, inner);
        assertEquals(List.of("COLD_MODEL", "INNER_COLD", "READY_MODEL"), svc.modelCodes());

        List<Map<String, Object>> results = svc.trainAll("admin");
        assertEquals(3, results.size());

        ArgumentCaptor<UebaModel> cap = ArgumentCaptor.forClass(UebaModel.class);
        verify(modelMapper, times(3)).updateById(cap.capture());
        UebaModel uCold = cap.getAllValues().stream().filter(u -> "COLD_START".equals(u.getStatus())
                && u.getId() == 100L).findFirst().orElseThrow();
        UebaModel uInner = cap.getAllValues().stream().filter(u -> "COLD_START".equals(u.getStatus())
                && u.getId() == 101L).findFirst().orElseThrow();
        UebaModel uReady = cap.getAllValues().stream().filter(u -> "READY".equals(u.getStatus())
                && u.getId() == 102L).findFirst().orElseThrow();

        assertEquals("COLD_START", uCold.getStatus());
        assertTrue(uCold.getRemark().contains("样本量 5"));
        assertEquals(1, uCold.getStateCount());
        assertEquals(1, uCold.getVersion());
        assertEquals(5L, uCold.getSampleCount());
        assertEquals("admin", uCold.getTrainedBy());
        assertNotNull(uCold.getTrainedAt());
        assertEquals(props.getTrainLookbackDays(), java.time.Duration.between(
                uCold.getTrainWindowStart(), uCold.getTrainWindowEnd()).toDays());

        assertEquals("COLD_START", uInner.getStatus(), "模型自身 ready=false 即使样本足够也冷启动");
        assertTrue(uInner.getRemark().contains("活跃用户不足"));

        assertEquals("READY", uReady.getStatus());
        assertEquals(2, uReady.getStateCount());
        assertEquals(30L, uReady.getSampleCount());
        assertEquals(1, uReady.getVersion());

        verify(stateMapper, times(3)).deleteByModel(anyString());
        verify(stateMapper, times(3)).batchUpsert(anyList());
        verify(modelMapper, times(3)).insert(any(UebaModel.class));
        verify(modelMapper, atLeastOnce()).selectAllOrdered();
    }

    @Test
    void trainMergesStoredParamsAndBumpsVersion() {
        TestModel m = new TestModel("PEER_GROUP");
        m.defaults.put("minUsers", 20);
        m.defaults.put("zThreshold", 3.0);
        m.trainer = p -> new TrainResult(List.of(state("PEER_GROUP")), 50, true, "ok");
        when(modelMapper.selectByCode("PEER_GROUP")).thenReturn(
                row(7L, "PEER_GROUP", 1, "UNTRAINED", 3, "{\"minUsers\":5}"));
        when(modelMapper.selectAllOrdered()).thenReturn(List.of());

        UebaModelService svc = service(m);
        Map<String, Object> r = svc.trainAll("tester").get(0);
        assertEquals(4, r.get("version"));
        assertEquals(5, m.lastParams.get("minUsers"), "落库参数覆盖默认值");
        assertEquals(3.0, m.lastParams.get("zThreshold"), "默认值补齐缺失参数");

        ArgumentCaptor<UebaModel> cap = ArgumentCaptor.forClass(UebaModel.class);
        verify(modelMapper).updateById(cap.capture());
        UebaModel u = cap.getValue();
        assertEquals(7L, u.getId());
        assertEquals(4, u.getVersion());
        assertEquals("READY", u.getStatus());
        assertTrue(u.getParamsJson().contains("\"minUsers\":5"));
        assertTrue(u.getParamsJson().contains("zThreshold"));
    }

    @Test
    void trainFailureIsIsolatedAndKeepsVersion() {
        TestModel bad = new TestModel("FAIL_MODEL");
        bad.trainer = p -> {
            throw new RuntimeException("db down");
        };
        TestModel ok = new TestModel("OK_MODEL");
        ok.trainer = p -> new TrainResult(List.of(state("OK_MODEL")), 40, true, "ok");
        when(modelMapper.selectByCode("FAIL_MODEL")).thenReturn(row(1L, "FAIL_MODEL", 1, "READY", 2, "{}"));
        when(modelMapper.selectByCode("OK_MODEL")).thenReturn(row(2L, "OK_MODEL", 1, "UNTRAINED", 0, "{}"));
        when(modelMapper.selectAllOrdered()).thenReturn(List.of());

        UebaModelService svc = service(bad, ok);
        List<Map<String, Object>> results = svc.trainAll("admin");
        assertEquals("FAILED", results.get(0).get("status"));
        assertEquals(2, results.get(0).get("version"));
        assertTrue(String.valueOf(results.get(0).get("remark")).contains("训练异常"));
        assertEquals("READY", results.get(1).get("status"));
        assertEquals(1, results.get(1).get("version"));

        ArgumentCaptor<UebaModel> cap = ArgumentCaptor.forClass(UebaModel.class);
        verify(modelMapper, times(2)).updateById(cap.capture());
        UebaModel failed = cap.getAllValues().stream().filter(u -> u.getId() == 1L).findFirst().orElseThrow();
        assertEquals("FAILED", failed.getStatus());
        assertEquals(2, failed.getVersion());
        assertEquals(0, failed.getStateCount());
        assertTrue(failed.getRemark().contains("db down"));
    }

    @Test
    void detectRunsOnlyEnabledReadyModelsAndDedupsByRedis() {
        TestModel m1 = new TestModel("M1");
        m1.detector = (log, p) -> List.of(new BehaviorSignal("M1", "USER", "alice", "异常A", 88,
                "actual-value", "expected-value", Map.of("k", "v")));
        TestModel m2 = new TestModel("M2");
        m2.detector = (log, p) -> List.of(new BehaviorSignal("M2", "USER", "alice", "异常B", 70,
                "a", "e", Map.of()));
        TestModel m3 = new TestModel("M3");
        m3.detector = (log, p) -> List.of(new BehaviorSignal("M3", "USER", "alice", "异常C", 70,
                "a", "e", Map.of()));

        when(modelMapper.selectAllOrdered()).thenReturn(List.of(
                row(1L, "M1", 1, "READY", 1, "{}"),
                row(2L, "M2", 0, "READY", 1, "{}"),       // 停用
                row(3L, "M3", 1, "COLD_START", 1, "{}"),  // 冷启动
                row(4L, "M4", 1, "READY", 1, "{}")));     // 无对应实现
        UebaModelService svc = service(m1, m2, m3);

        AuditLog log = new AuditLog();
        log.setUserName("alice");
        log.setLogTime(LocalDateTime.of(2026, 12, 21, 10, 0));

        svc.detect(log);
        verify(anomalyMapper, times(1)).insert(any(BehaviorAnomaly.class));
        assertEquals(0, m2.detectCalls, "停用模型不参与检测");
        assertEquals(0, m3.detectCalls, "COLD_START 模型不参与检测");

        ArgumentCaptor<BehaviorAnomaly> cap = ArgumentCaptor.forClass(BehaviorAnomaly.class);
        verify(anomalyMapper).insert(cap.capture());
        BehaviorAnomaly a = cap.getValue();
        assertEquals("USER", a.getSubjectType());
        assertEquals("alice", a.getSubjectKey());
        assertEquals("M1", a.getDimension());
        assertEquals("异常A", a.getAnomalyType());
        assertEquals(88, a.getDeviationScore());
        assertEquals("actual-value", a.getActualValue());
        assertEquals("expected-value", a.getExpectedValue());
        assertEquals(0, a.getStatus());
        assertEquals(0, a.getDeleted());
        assertEquals(log.getLogTime(), a.getEventTime());
        assertTrue(a.getDetailJson().contains("\"k\":\"v\""));

        ArgumentCaptor<String> keyCap = ArgumentCaptor.forClass(String.class);
        verify(valueOps).setIfAbsent(keyCap.capture(), eq("1"), eq(6L), eq(TimeUnit.HOURS));
        assertEquals("behavior:anomaly:M1:USER:alice:异常A:2026-12-21", keyCap.getValue());

        // Redis 去重命中：不再落库
        when(valueOps.setIfAbsent(anyString(), any(), anyLong(), any(TimeUnit.class))).thenReturn(false);
        svc.detect(log);
        assertEquals(2, m1.detectCalls, "两次 detect 均进入 READY 模型，第二次被 Redis 去重");
        verify(anomalyMapper, times(1)).insert(any(BehaviorAnomaly.class));
    }

    @Test
    void detectSkipsWhenDisabledOrSignalDedupThrows() {
        TestModel m1 = new TestModel("M1");
        m1.detector = (log, p) -> List.of(new BehaviorSignal("M1", "USER", "alice", "异常A", 88,
                "a", "e", Map.of()));
        when(modelMapper.selectAllOrdered()).thenReturn(List.of(row(1L, "M1", 1, "READY", 1, "{}")));
        UebaModelService svc = service(m1);

        props.setEnabled(false);
        svc.detect(new AuditLog());
        verify(modelMapper, never()).selectAllOrdered();

        props.setEnabled(true);
        when(valueOps.setIfAbsent(anyString(), any(), anyLong(), any(TimeUnit.class)))
                .thenThrow(new RuntimeException("redis down"));
        assertDoesNotThrow(() -> svc.detect(new AuditLog()));
        verify(anomalyMapper, never()).insert(any(BehaviorAnomaly.class));
        assertEquals(1, m1.detectCalls, "重新启用后进入模型检测，但去重异常时不落库");
    }

    @Test
    void detectAsyncSubmitsToAlertPoolAndSwallowsRejection() {
        TestModel m1 = new TestModel("M1");
        m1.detector = (log, p) -> List.of();
        when(modelMapper.selectAllOrdered()).thenReturn(List.of(row(1L, "M1", 1, "READY", 1, "{}")));
        doAnswer(inv -> {
            ((Runnable) inv.getArgument(0)).run();
            return null;
        }).when(alertPool).submit(any(Runnable.class));

        UebaModelService svc = service(m1);
        AuditLog log = new AuditLog();
        log.setLogTime(LocalDateTime.now());
        svc.detectAsync(log);
        verify(alertPool).submit(any(Runnable.class));
        assertEquals(1, m1.detectCalls);
        assertSame(log, m1.lastDetectLog);

        // 队列饱和：不抛异常
        reset(alertPool);
        when(poolManager.getAlertPool()).thenReturn(alertPool);
        doThrow(new RejectedExecutionException("full")).when(alertPool).submit(any(Runnable.class));
        assertDoesNotThrow(() -> svc.detectAsync(log));
    }

    @Test
    void toggleAndStatesPage() {
        TestModel m1 = new TestModel("PEER_GROUP");
        when(modelMapper.selectByCode("PEER_GROUP")).thenReturn(row(7L, "PEER_GROUP", 1, "READY", 1, "{}"));
        when(modelMapper.selectAllOrdered()).thenReturn(List.of());
        UebaModelService svc = service(m1);

        UebaModel toggled = svc.toggle("peer_group", false);
        assertNotNull(toggled);
        assertEquals(0, toggled.getEnabled());
        ArgumentCaptor<UebaModel> cap = ArgumentCaptor.forClass(UebaModel.class);
        verify(modelMapper).updateById(cap.capture());
        assertEquals(7L, cap.getValue().getId());
        assertEquals(0, cap.getValue().getEnabled());
        assertThrows(IllegalArgumentException.class, () -> svc.toggle("NOPE", true));

        UebaModelState st = state("PEER_GROUP");
        when(stateMapper.selectPageStates("PEER_GROUP", "ali", 200L, 200L)).thenReturn(List.of(st));
        when(stateMapper.countStates("PEER_GROUP", "ali")).thenReturn(401L);
        PageResult<UebaModelState> page = svc.states("peer_group", " ali ", 2, 9999);
        assertEquals(401, page.getTotal());
        assertEquals(2, page.getPage());
        assertEquals(200, page.getSize());
        assertEquals(1, page.getList().size());
        assertThrows(IllegalArgumentException.class, () -> svc.states("NOPE", null, 1, 20));
    }

    @Test
    void listModelsInitializesDefaultRowsOnce() {
        TestModel m1 = new TestModel("FIRST_SEEN");
        m1.defaults.put("minPairs", 20);
        AtomicReference<UebaModel> inserted = new AtomicReference<>();
        when(modelMapper.selectByCode("FIRST_SEEN")).thenReturn(null);
        when(modelMapper.insert(any(UebaModel.class))).thenAnswer(inv -> {
            inserted.set(inv.getArgument(0));
            return 1;
        });
        when(modelMapper.selectAllOrdered()).thenReturn(List.of());
        UebaModelService svc = service(m1);

        List<UebaModel> rows = svc.listModels();
        assertTrue(rows.isEmpty());
        UebaModel n = inserted.get();
        assertNotNull(n);
        assertEquals("FIRST_SEEN", n.getModelCode());
        assertEquals("测试模型-FIRST_SEEN", n.getModelName());
        assertEquals(1, n.getEnabled());
        assertEquals("UNTRAINED", n.getStatus());
        assertEquals(0, n.getVersion());
        assertEquals(0L, n.getDeleted());
        assertTrue(n.getParamsJson().contains("\"minPairs\":20"));

        // 已存在时不重复插入
        when(modelMapper.selectByCode("FIRST_SEEN")).thenReturn(row(9L, "FIRST_SEEN", 1, "READY", 1, "{}"));
        svc.listModels();
        verify(modelMapper, times(1)).insert(any(UebaModel.class));
    }
}
