package com.audit.soar;

import com.audit.entity.*;
import com.audit.mapper.AlertEventMapper;
import com.audit.mapper.ResponseActionMapper;
import com.audit.soar.action.ActionResult;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.*;

/** R4 剧本服务：保存校验、编码唯一、版本递增、运行校验与路由、执行详情、统计聚合 */
class PlaybookServiceTest {

    private static final String VALID_GRAPH = """
            {"start":"notify","nodes":[
              {"key":"notify","type":"ACTION","name":"发通知","config":{"actionType":"NOTIFY"}}
            ]}
            """;

    private InMemorySoarStore store;
    private final Map<Long, ResponseAction> actions = new LinkedHashMap<>();
    private ResponseActionMapper actionMapper;
    private AlertEventMapper alertEventMapper;
    private PlaybookEngine engine;
    private PlaybookService service;

    @BeforeEach
    void setUp() {
        store = new InMemorySoarStore();
        actions.clear();
        actionMapper = mock(ResponseActionMapper.class);
        when(actionMapper.selectById(any())).thenAnswer(inv -> {
            Object k = inv.getArgument(0);
            return k == null ? null : actions.get(((Number) k).longValue());
        });
        alertEventMapper = mock(AlertEventMapper.class);
        engine = mock(PlaybookEngine.class);
        service = new PlaybookService(store.playbookMapper(), store.executionMapper(), store.nodeRunMapper(),
                store.approvalMapper(), actionMapper, alertEventMapper, engine);
    }

    private ResponseAction action(long id, String type, String risk, int enabled) {
        ResponseAction a = new ResponseAction();
        a.setId(id);
        a.setActionName(type + "-" + id);
        a.setActionType(type);
        a.setRiskLevel(risk);
        a.setEnabled(enabled);
        a.setUrl("https://api.example.com/" + type.toLowerCase());
        actions.put(id, a);
        return a;
    }

    private SoarPlaybook input(String code, String graph) {
        SoarPlaybook pb = new SoarPlaybook();
        pb.setPlaybookCode(code);
        pb.setName("剧本 " + code);
        pb.setGraphJson(graph);
        return pb;
    }

    private static String msg(IllegalArgumentException e) {
        return e.getMessage() == null ? "" : e.getMessage();
    }

    // ==================== save ====================

    @Test
    void saveRejectsMalformedFields() {
        assertTrue(msg(assertThrows(IllegalArgumentException.class, () -> service.save(null, "alice")))
                .contains("不能为空"));
        assertTrue(msg(assertThrows(IllegalArgumentException.class,
                () -> service.save(input("1abc", VALID_GRAPH), "alice"))).contains("剧本编码"));
        assertTrue(msg(assertThrows(IllegalArgumentException.class,
                () -> service.save(input("x", VALID_GRAPH), "alice"))).contains("剧本编码"));
        SoarPlaybook noName = input("valid-code", VALID_GRAPH);
        noName.setName("  ");
        assertTrue(msg(assertThrows(IllegalArgumentException.class, () -> service.save(noName, "alice")))
                .contains("名称"));
        SoarPlaybook longName = input("valid-code", VALID_GRAPH);
        longName.setName("x".repeat(129));
        assertThrows(IllegalArgumentException.class, () -> service.save(longName, "alice"));
        SoarPlaybook longDesc = input("valid-code", VALID_GRAPH);
        longDesc.setDescription("d".repeat(501));
        assertThrows(IllegalArgumentException.class, () -> service.save(longDesc, "alice"));
        SoarPlaybook badLevel = input("valid-code", VALID_GRAPH);
        badLevel.setTriggerMinLevel(6);
        assertTrue(msg(assertThrows(IllegalArgumentException.class, () -> service.save(badLevel, "alice")))
                .contains("1-5"));
        SoarPlaybook badFlag = input("valid-code", VALID_GRAPH);
        badFlag.setAutoExecute(2);
        assertTrue(msg(assertThrows(IllegalArgumentException.class, () -> service.save(badFlag, "alice")))
                .contains("0 或 1"));
        SoarPlaybook badTimeout = input("valid-code", VALID_GRAPH);
        badTimeout.setTimeoutSeconds(86401);
        assertThrows(IllegalArgumentException.class, () -> service.save(badTimeout, "alice"));
        SoarPlaybook ghost = input("valid-code", VALID_GRAPH);
        ghost.setId(999L);
        assertTrue(msg(assertThrows(IllegalArgumentException.class, () -> service.save(ghost, "alice")))
                .contains("剧本不存在"));
        assertTrue(store.playbooks.isEmpty(), "非法输入不得落库");
    }

    @Test
    void saveCreatesVersionedPlaybookAndRejectsDuplicateCode() {
        SoarPlaybook created = service.save(input("  pb-login-brute  ", VALID_GRAPH), "alice");
        assertNotNull(created.getId());
        assertEquals("pb-login-brute", created.getPlaybookCode(), "编码应去除首尾空白");
        assertEquals(1, created.getVersion());
        assertEquals("alice", created.getCreatedBy());
        assertEquals(0, created.getAutoExecute());
        assertEquals(0, created.getDryRun());
        assertEquals(1, created.getEnabled());
        assertEquals(3600, created.getTimeoutSeconds());
        assertNull(created.getTriggerAlertType(), "空白触发类型归一化为 null");

        IllegalArgumentException dup = assertThrows(IllegalArgumentException.class,
                () -> service.save(input("pb-login-brute", VALID_GRAPH), "bob"));
        assertTrue(msg(dup).contains("编码已存在"));

        // 更新：名称/图变更、版本 +1、编码不允许改成别的
        SoarPlaybook upd = new SoarPlaybook();
        upd.setId(created.getId());
        upd.setPlaybookCode("pb-renamed");
        upd.setName("改名后的剧本");
        upd.setDescription("desc");
        upd.setGraphJson("""
                {"start":"wait","nodes":[
                  {"key":"wait","type":"WAIT","config":{"seconds":30},"next":"n"},
                  {"key":"n","type":"ACTION","config":{"actionType":"NOTIFY"}}
                ]}
                """);
        upd.setTriggerMinLevel(4);
        upd.setTriggerAlertType(" 暴力破解 ");
        upd.setAutoExecute(1);
        upd.setDryRun(1);
        upd.setEnabled(0);
        upd.setTimeoutSeconds(600);
        SoarPlaybook saved = service.save(upd, "bob");
        assertEquals(created.getId(), saved.getId());
        assertEquals("pb-login-brute", saved.getPlaybookCode(), "编码不可变更");
        assertEquals("改名后的剧本", saved.getName());
        assertEquals(2, saved.getVersion());
        assertEquals(4, saved.getTriggerMinLevel());
        assertEquals("暴力破解", saved.getTriggerAlertType());
        assertEquals(1, saved.getAutoExecute());
        assertEquals(1, saved.getDryRun());
        assertEquals(0, saved.getEnabled());
        assertEquals(600, saved.getTimeoutSeconds());
        assertEquals("alice", saved.getCreatedBy(), "创建人保持不变");

        // 更新时保持自身编码不算重复
        SoarPlaybook again = new SoarPlaybook();
        again.setId(created.getId());
        again.setPlaybookCode("pb-login-brute");
        again.setName("第三次");
        again.setGraphJson(VALID_GRAPH);
        assertEquals(3, service.save(again, "bob").getVersion());
        assertEquals(1, store.playbooks.size());
    }

    @Test
    void saveValidatesGraphReferencesAndCycles() {
        // 引用不存在的目录动作
        String badRef = """
                {"start":"a","nodes":[{"key":"a","type":"ACTION","config":{"actionId":42}}]}
                """;
        assertTrue(msg(assertThrows(IllegalArgumentException.class,
                () -> service.save(input("pb-bad-ref", badRef), "alice")))
                .contains("动作不存在"));

        // 引用已停用的目录动作
        action(7L, "BLOCK_IP", "HIGH", 0);
        String disabledRef = """
                {"start":"a","nodes":[{"key":"a","type":"ACTION","config":{"actionId":7}}]}
                """;
        assertTrue(msg(assertThrows(IllegalArgumentException.class,
                () -> service.save(input("pb-disabled-ref", disabledRef), "alice")))
                .contains("停用"));

        // 环
        String cycle = """
                {"start":"a","nodes":[
                  {"key":"a","type":"ACTION","config":{"actionType":"NOTIFY"},"next":"b"},
                  {"key":"b","type":"ACTION","config":{"actionType":"NOTIFY"},"next":"a"}
                ]}
                """;
        assertTrue(msg(assertThrows(IllegalArgumentException.class,
                () -> service.save(input("pb-cycle", cycle), "alice")))
                .toLowerCase().contains("环"));

        // 条件表达式非法
        String badExpr = """
                {"start":"c","nodes":[
                  {"key":"c","type":"CONDITION","config":{"branches":[{"expr":"threatLevel >= ","next":"n"}]},"next":"n"},
                  {"key":"n","type":"ACTION","config":{"actionType":"NOTIFY"}}
                ]}
                """;
        assertThrows(IllegalArgumentException.class, () -> service.save(input("pb-expr", badExpr), "alice"));

        // 子流程不能引用自身
        String self = """
                {"start":"s","nodes":[{"key":"s","type":"SUBPLAYBOOK","config":{"playbookCode":"pb-self"}}]}
                """;
        assertThrows(IllegalArgumentException.class, () -> service.save(input("pb-self", self), "alice"));

        assertTrue(store.playbooks.isEmpty(), "校验失败不得落库");
    }

    @Test
    void saveAcceptsCatalogActionAndCompensationAndWaitBounds() {
        action(1L, "BLOCK_IP", "HIGH", 1);
        String graph = """
                {"start":"check","nodes":[
                  {"key":"check","type":"CONDITION","config":{"branches":[
                    {"expr":"threatLevel >= 4 && sourceIp != ''","next":"block"}]},"next":"notify"},
                  {"key":"block","type":"ACTION","name":"封禁","config":{"actionId":1},"next":"notify",
                   "retry":{"max":2,"intervalSeconds":5},"timeoutSeconds":60,
                   "compensate":{"actionType":"NOTIFY","name":"解封","params":{"recipient":"netops"}}},
                  {"key":"notify","type":"ACTION","name":"通知","config":{"actionType":"NOTIFY"}}
                ]}
                """;
        SoarPlaybook pb = service.save(input("pb-ok", graph), "alice");
        assertEquals(1, pb.getVersion());
        assertEquals(graph, pb.getGraphJson());
    }

    // ==================== toggle / delete ====================

    @Test
    void toggleAndDeleteValidateExistenceAndFlags() {
        assertThrows(IllegalArgumentException.class, () -> service.toggle(1L, 2, "alice"));
        assertThrows(IllegalArgumentException.class, () -> service.toggle(1L, 1, "alice"));
        assertThrows(IllegalArgumentException.class, () -> service.delete(1L));

        SoarPlaybook pb = service.save(input("pb-toggle", VALID_GRAPH), "alice");
        assertEquals(0, service.toggle(pb.getId(), 0, "alice").getEnabled());
        assertEquals(1, service.toggle(pb.getId(), 1, "alice").getEnabled());
        service.delete(pb.getId());
        assertNull(store.playbookMapper().selectById(pb.getId()), "逻辑删除后查不到");
        assertThrows(IllegalArgumentException.class, () -> service.delete(pb.getId()));
    }

    // ==================== run ====================

    @Test
    void runValidatesAndDelegatesToEngine() {
        assertThrows(IllegalArgumentException.class, () -> service.run(404L, 1L, null, "alice"));

        SoarPlaybook pb = service.save(input("pb-run", VALID_GRAPH), "alice");
        SoarPlaybook disabled = new SoarPlaybook();
        disabled.setId(pb.getId());
        disabled.setEnabled(0);
        store.playbookMapper().updateById(disabled);
        assertTrue(msg(assertThrows(IllegalArgumentException.class,
                () -> service.run(pb.getId(), 1L, null, "alice"))).contains("未启用"));

        SoarPlaybook enabled = new SoarPlaybook();
        enabled.setId(pb.getId());
        enabled.setEnabled(1);
        enabled.setDryRun(1);
        store.playbookMapper().updateById(enabled);

        assertTrue(msg(assertThrows(IllegalArgumentException.class,
                () -> service.run(pb.getId(), null, null, "alice"))).contains("alertId"));
        assertTrue(msg(assertThrows(IllegalArgumentException.class,
                () -> service.run(pb.getId(), 9L, null, "alice"))).contains("告警不存在"));

        AlertEvent alert = new AlertEvent();
        alert.setId(9L);
        alert.setAlertTitle("t");
        when(alertEventMapper.selectById(9L)).thenReturn(alert);
        SoarExecution exec = new SoarExecution();
        exec.setId(77L);
        when(engine.submitStart(any(), any(), anyString(), anyBoolean(), anyString())).thenReturn(exec);

        // 未指定 dryRun：取剧本配置（1）
        assertSame(exec, service.run(pb.getId(), 9L, null, "alice"));
        verify(engine).submitStart(eq(store.playbookMapper().selectById(pb.getId())), eq(alert),
                eq(PlaybookEngine.TRIGGER_MANUAL), eq(true), eq("alice"));

        // 显式覆盖为 false
        service.run(pb.getId(), 9L, false, "bob");
        verify(engine).submitStart(any(), eq(alert), eq(PlaybookEngine.TRIGGER_MANUAL), eq(false), eq("bob"));
    }

    @Test
    void manualRunDefaultsToNonDryWhenPlaybookNotDry() {
        SoarPlaybook pb = service.save(input("pb-run-real", VALID_GRAPH), "alice");
        AlertEvent alert = new AlertEvent();
        alert.setId(11L);
        when(alertEventMapper.selectById(11L)).thenReturn(alert);
        when(engine.submitStart(any(), any(), anyString(), anyBoolean(), anyString())).thenReturn(new SoarExecution());
        service.run(pb.getId(), 11L, null, "alice");
        verify(engine).submitStart(any(), eq(alert), eq(PlaybookEngine.TRIGGER_MANUAL), eq(false), eq("alice"));
        verify(engine, times(1)).submitStart(any(), any(), anyString(), anyBoolean(), anyString());
    }

    // ==================== detail / statistics ====================

    @Test
    void executionDetailReturnsNullWhenMissingAndGroupsWhenPresent() {
        assertNull(service.executionDetail(12345L));

        SoarExecution exec = new SoarExecution();
        exec.setId(88L);
        exec.setPlaybookCode("pb-x");
        exec.setStatus(SoarExecution.STATUS_SUCCEEDED);
        store.executionMapper().insert(exec);

        SoarNodeRun run = new SoarNodeRun();
        run.setExecutionId(88L);
        run.setNodeKey("n1");
        run.setNodeType("ACTION");
        run.setStatus(SoarNodeRun.STATUS_SUCCEEDED);
        store.nodeRunMapper().insert(run);

        SoarApproval ap = new SoarApproval();
        ap.setExecutionId(88L);
        ap.setPlaybookCode("pb-x");
        ap.setNodeKey("n1");
        ap.setStatus(SoarApproval.STATUS_APPROVED);
        store.approvalMapper().insert(ap);

        Map<String, Object> detail = service.executionDetail(88L);
        assertNotNull(detail);
        assertEquals(88L, ((SoarExecution) detail.get("execution")).getId());
        assertEquals(1, ((List<?>) detail.get("nodeRuns")).size());
        assertEquals(1, ((List<?>) detail.get("approvals")).size());
        assertEquals("n1", ((SoarNodeRun) ((List<?>) detail.get("nodeRuns")).get(0)).getNodeKey());
    }

    @Test
    void statisticsAggregatesStatusesActiveApprovalsAndSuccessRate() {
        // 空数据：六个状态齐全且均为 0，成功率 0
        Map<String, Object> empty = service.statistics(null);
        assertEquals(30, empty.get("days"));
        assertEquals(0L, empty.get("total"));
        assertEquals(0.0, empty.get("successRate"));
        @SuppressWarnings("unchecked")
        Map<String, Object> emptyBy = (Map<String, Object>) empty.get("byStatus");
        assertEquals(6, emptyBy.size());
        for (String s : new String[]{SoarExecution.STATUS_RUNNING, SoarExecution.STATUS_WAITING,
                SoarExecution.STATUS_WAITING_APPROVAL, SoarExecution.STATUS_SUCCEEDED,
                SoarExecution.STATUS_FAILED, SoarExecution.STATUS_CANCELLED}) {
            assertEquals(0L, emptyBy.get(s), "状态 " + s + " 应预置为 0");
        }

        service.save(input("pb-stat", VALID_GRAPH), "alice");
        service.save(input("pb-stat-2", VALID_GRAPH), "alice");
        store.playbookMapper().deleteById(store.playbookMapper().selectByCode("pb-stat-2").getId());

        insertExec("SUCCEEDED", 0);
        insertExec("SUCCEEDED", 0);
        insertExec("SUCCEEDED", 1);
        insertExec("FAILED", 0);
        insertExec("RUNNING", 0);
        insertExec("WAITING_APPROVAL", 0);

        SoarApproval pending = new SoarApproval();
        pending.setExecutionId(1L);
        pending.setStatus(SoarApproval.STATUS_PENDING);
        store.approvalMapper().insert(pending);
        SoarApproval done = new SoarApproval();
        done.setExecutionId(1L);
        done.setStatus(SoarApproval.STATUS_APPROVED);
        store.approvalMapper().insert(done);

        Map<String, Object> st = service.statistics(7);
        assertEquals(7, st.get("days"));
        assertEquals(6L, st.get("total"));
        assertEquals(2L, st.get("active"), "RUNNING + WAITING_APPROVAL 计入活跃");
        assertEquals(1L, st.get("pendingApprovals"));
        assertEquals(1L, st.get("playbooks"));
        assertEquals(1L, st.get("enabledPlaybooks"));
        assertEquals(50.0, st.get("successRate"), "3/6 = 50%");
        @SuppressWarnings("unchecked")
        Map<String, Object> by = (Map<String, Object>) st.get("byStatus");
        assertEquals(3L, by.get(SoarExecution.STATUS_SUCCEEDED));
        assertEquals(1L, by.get(SoarExecution.STATUS_FAILED));
        assertEquals(1L, by.get(SoarExecution.STATUS_RUNNING));
        assertEquals(1L, by.get(SoarExecution.STATUS_WAITING_APPROVAL));
        assertEquals(0L, by.get(SoarExecution.STATUS_WAITING));
        assertEquals(0L, by.get(SoarExecution.STATUS_CANCELLED));

        // 非法天数被夹到 [1,365]
        assertEquals(1, service.statistics(0).get("days"));
        assertEquals(365, service.statistics(9999).get("days"));
    }

    private void insertExec(String status, int dryRun) {
        SoarExecution e = new SoarExecution();
        e.setPlaybookCode("pb-stat");
        e.setPlaybookName("剧本 pb-stat");
        e.setStatus(status);
        e.setDryRun(dryRun);
        e.setTriggerType(PlaybookEngine.TRIGGER_MANUAL);
        e.setStartedAt(LocalDateTime.now());
        e.setCreateTime(LocalDateTime.now());
        store.executionMapper().insert(e);
    }

    @Test
    void deleteRejectsPlaybookWithActiveExecutions() {
        SoarPlaybook pb = service.save(input("pb-del-active", VALID_GRAPH), "alice");
        SoarExecution e = new SoarExecution();
        e.setPlaybookId(pb.getId());
        e.setPlaybookCode(pb.getPlaybookCode());
        e.setStatus(SoarExecution.STATUS_WAITING_APPROVAL);
        e.setTriggerType(PlaybookEngine.TRIGGER_MANUAL);
        e.setDryRun(0);
        store.executionMapper().insert(e);

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> service.delete(pb.getId()));
        assertTrue(msg(ex).contains("运行中"), msg(ex));
        assertNotNull(store.playbookMapper().selectById(pb.getId()), "存在活跃执行时剧本不得被删除");

        // 执行进入终态后允许删除
        e.setStatus(SoarExecution.STATUS_SUCCEEDED);
        store.executionMapper().updateById(e);
        service.delete(pb.getId());
        assertNull(store.playbookMapper().selectById(pb.getId()), "执行结束后可正常删除");
    }

    @Test
    void normalizeRiskAcceptsKnownLevelsOnly() {
        assertEquals("LOW", PlaybookService.normalizeRisk(null));
        assertEquals("LOW", PlaybookService.normalizeRisk(" "));
        assertEquals("MEDIUM", PlaybookService.normalizeRisk(" medium "));
        assertEquals("HIGH", PlaybookService.normalizeRisk("HIGH"));
        assertThrows(IllegalArgumentException.class, () -> PlaybookService.normalizeRisk("CRITICAL"));
    }
}
