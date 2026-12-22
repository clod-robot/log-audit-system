package com.audit.soar;

import com.audit.collector.cloud.CloudSecretCipher;
import com.audit.concurrent.ThreadPoolManager;
import com.audit.entity.*;
import com.audit.mapper.ResponseActionMapper;
import com.audit.soar.action.ActionContext;
import com.audit.soar.action.ActionDef;
import com.audit.soar.action.ActionResult;
import com.audit.soar.action.ActionSecretService;
import com.audit.soar.action.SoarActionAdapter;
import com.audit.soar.action.SoarActionRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiFunction;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

/**
 * R4 剧本引擎：条件分支、高危审批门控、显式审批、重试、失败分支、补偿与回滚、
 * 等待恢复、超时、并行、子流程、取消、告警自动触发与演练模式。
 */
class PlaybookEngineTest {

    static class FakeAdapter implements SoarActionAdapter {
        final String type;
        final List<String> log;
        final List<ActionContext> contexts = new CopyOnWriteArrayList<>();
        final List<ActionDef> defs = new CopyOnWriteArrayList<>();
        final AtomicInteger calls = new AtomicInteger();
        volatile BiFunction<ActionDef, ActionContext, ActionResult> behavior;

        FakeAdapter(String type, List<String> log) {
            this.type = type;
            this.log = log;
        }

        @Override
        public String type() {
            return type;
        }

        @Override
        public ActionResult execute(ActionDef def, ActionContext ctx) {
            calls.incrementAndGet();
            contexts.add(ctx);
            defs.add(def);
            log.add("call:" + type + ":" + ctx.nodeKey() + ":" + def.name + ":" + (ctx.dryRun() ? "dry" : "real"));
            if (behavior != null) {
                return behavior.apply(def, ctx);
            }
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("done_" + ctx.nodeKey(), "ok");
            return ActionResult.ok(type + " ok", "req-" + type, "resp-" + type, out);
        }
    }

    private InMemorySoarStore store;
    private ResponseActionMapper actionMapper;
    private final Map<Long, ResponseAction> actionRows = new HashMap<>();
    private final Map<String, FakeAdapter> adapters = new HashMap<>();
    private final List<String> log = new CopyOnWriteArrayList<>();
    private SoarProperties props;
    private ThreadPoolManager poolManager;
    private ExecutorService alertPool;
    private PlaybookEngine engine;
    private AlertEvent alert;

    @BeforeEach
    void setUp() {
        store = new InMemorySoarStore();
        log.clear();
        actionRows.clear();
        adapters.clear();
        for (String t : new String[]{"WEBHOOK", "BLOCK_IP", "DISABLE_ACCOUNT", "ISOLATE_HOST", "NOTIFY", "CREATE_TICKET"}) {
            adapters.put(t, new FakeAdapter(t, log));
        }
        actionMapper = mock(ResponseActionMapper.class);
        when(actionMapper.selectById(any())).thenAnswer(inv -> {
            Object a = inv.getArgument(0);
            return a == null ? null : actionRows.get(((Number) a).longValue());
        });
        props = new SoarProperties();
        props.setEnabled(true);
        props.setApprovalTimeoutSeconds(3600);
        props.setWaitMaxSeconds(3600);
        props.setMaxDepth(3);
        props.setParallelThreads(4);
        poolManager = mock(ThreadPoolManager.class);
        alertPool = mock(ExecutorService.class);
        when(poolManager.getAlertPool()).thenReturn(alertPool);
        CloudSecretCipher cipher = mock(CloudSecretCipher.class);
        when(cipher.decrypt(any())).thenAnswer(inv -> inv.getArgument(0));
        ActionSecretService actionSecrets = new ActionSecretService(cipher);
        engine = new PlaybookEngine(store.playbookMapper(), store.executionMapper(), store.nodeRunMapper(),
                store.approvalMapper(), actionMapper, new SoarActionRegistry(new ArrayList<>(adapters.values())),
                props, poolManager, actionSecrets);
        alert = new AlertEvent();
        alert.setId(5001L);
        alert.setEventId("EVT-1");
        alert.setAlertTitle("暴力破解登录");
        alert.setAlertType("暴力破解");
        alert.setThreatLevel(5);
        alert.setRiskScore(90);
        alert.setSourceIp("203.0.113.9");
        alert.setUserName("alice");
        alert.setAssetName("web-01");
        alert.setRuleName("bf-login");
        alert.setEventTime(LocalDateTime.now());
    }

    private ResponseAction catalogAction(long id, String name, String type, String risk, int enabled) {
        ResponseAction a = new ResponseAction();
        a.setId(id);
        a.setActionName(name);
        a.setActionType(type);
        a.setRiskLevel(risk);
        a.setEnabled(enabled);
        a.setUrl("https://api.example.com/" + type.toLowerCase());
        actionRows.put(id, a);
        return a;
    }

    private SoarPlaybook savePlaybook(String code, String graphJson) {
        SoarPlaybook pb = new SoarPlaybook();
        pb.setId(1000L + store.playbooks.size() + 1);
        pb.setPlaybookCode(code);
        pb.setName("剧本-" + code);
        pb.setGraphJson(graphJson);
        pb.setEnabled(1);
        pb.setAutoExecute(0);
        pb.setDryRun(0);
        pb.setTimeoutSeconds(3600);
        pb.setVersion(1);
        store.playbookMapper().insert(pb);
        return store.playbookMapper().selectById(pb.getId());
    }

    private SoarExecution start(SoarPlaybook pb, boolean dryRun) {
        return engine.start(pb, alert, "MANUAL", dryRun, "alice");
    }

    private List<SoarNodeRun> runs(Long execId) {
        return store.nodeRunMapper().listByExecution(execId, 500);
    }

    private SoarNodeRun runOf(Long execId, String nodeKey) {
        return store.nodeRunMapper().selectLatest(execId, nodeKey);
    }

    private List<SoarApproval> approvals(Long execId) {
        return store.approvalMapper().page(null, execId, 0, 100, null);
    }

    private static final String COND_BLOCK_NOTIFY = """
            {"start":"check","nodes":[
              {"key":"check","type":"CONDITION","name":"是否高危","config":{"branches":[
                {"expr":"threatLevel >= 4 && sourceIp != ''","next":"block"}]},"next":"notify"},
              {"key":"block","type":"ACTION","name":"封禁源IP","config":{"actionId":1,"params":{"op":"block"}},"next":"notify"},
              {"key":"notify","type":"ACTION","name":"通知","config":{"actionId":2}}
            ]}
            """;

    // ==================== 验收主链路：告警 → 条件 → 封禁 → 通知（dry-run） ====================

    @Test
    void dryRunAlertConditionBlockNotifyLeavesFullTrace() {
        catalogAction(1L, "封禁IP", "BLOCK_IP", "HIGH", 1);
        catalogAction(2L, "发通知", "NOTIFY", "LOW", 1);
        SoarPlaybook pb = savePlaybook("pb-block", COND_BLOCK_NOTIFY);

        SoarExecution exec = start(pb, true);

        assertEquals(SoarExecution.STATUS_SUCCEEDED, exec.getStatus());
        assertEquals(1, exec.getDryRun());
        assertEquals("MANUAL", exec.getTriggerType());
        assertNotNull(exec.getFinishedAt());
        assertNotNull(exec.getDurationMs());
        // 演练模式：高危动作不触发审批门控，直接记录计划请求
        assertTrue(approvals(exec.getId()).isEmpty());
        assertEquals(0, store.approvalMapper().countPending());

        List<SoarNodeRun> trace = runs(exec.getId());
        assertEquals(3, trace.size());
        assertEquals(List.of("check", "block", "notify"), trace.stream().map(SoarNodeRun::getNodeKey).toList());
        assertTrue(trace.stream().allMatch(r -> SoarNodeRun.STATUS_SUCCEEDED.equals(r.getStatus())));
        assertEquals("CONDITION", trace.get(0).getNodeType());
        assertEquals("ACTION", trace.get(1).getNodeType());
        assertTrue(trace.get(0).getOutputJson().contains("threatLevel >= 4"));
        assertTrue(trace.get(1).getInputJson().contains("BLOCK_IP"));

        // 适配器被调用但全部处于 dry-run 上下文，顺序为 block → notify
        FakeAdapter block = adapters.get("BLOCK_IP");
        FakeAdapter notify = adapters.get("NOTIFY");
        assertEquals(1, block.calls.get());
        assertEquals(1, notify.calls.get());
        assertTrue(block.contexts.get(0).dryRun());
        assertTrue(notify.contexts.get(0).dryRun());
        assertTrue(log.indexOf(log.stream().filter(s -> s.startsWith("call:BLOCK_IP:block")).findFirst().orElseThrow())
                < log.indexOf(log.stream().filter(s -> s.startsWith("call:NOTIFY:notify")).findFirst().orElseThrow()));

        // 产出变量写入上下文供后续节点/补偿使用
        Map<String, Object> ctx = engine.readContext(exec);
        assertEquals("ok", ctx.get("done_block"));
        assertEquals("ok", ctx.get("done_notify"));
        assertEquals(5001L, ((Number) ctx.get("alertId")).longValue());
        PlaybookEngine.RuntimeState rt = engine.readRuntime(exec);
        assertNull(rt.cursor);
        assertTrue(rt.compensateStack.isEmpty());
    }

    @Test
    void conditionFalseTakesDefaultBranch() {
        catalogAction(1L, "封禁IP", "BLOCK_IP", "HIGH", 1);
        catalogAction(2L, "发通知", "NOTIFY", "LOW", 1);
        alert.setThreatLevel(2);
        SoarPlaybook pb = savePlaybook("pb-branch", COND_BLOCK_NOTIFY);

        SoarExecution exec = start(pb, true);

        assertEquals(SoarExecution.STATUS_SUCCEEDED, exec.getStatus());
        assertEquals(0, adapters.get("BLOCK_IP").calls.get());
        assertEquals(1, adapters.get("NOTIFY").calls.get());
        List<SoarNodeRun> trace = runs(exec.getId());
        assertEquals(List.of("check", "notify"), trace.stream().map(SoarNodeRun::getNodeKey).toList());
        assertTrue(trace.get(0).getOutputJson().contains("default"));
    }

    // ==================== 高危动作审批门控 ====================

    @Test
    void highRiskActionPausesForApprovalThenExecutes() {
        catalogAction(1L, "封禁IP", "BLOCK_IP", "HIGH", 1);
        catalogAction(2L, "发通知", "NOTIFY", "LOW", 1);
        SoarPlaybook pb = savePlaybook("pb-gate", COND_BLOCK_NOTIFY);

        SoarExecution exec = start(pb, false);

        assertEquals(SoarExecution.STATUS_WAITING_APPROVAL, exec.getStatus());
        assertEquals(0, adapters.get("BLOCK_IP").calls.get(), "未审批前不得执行高危动作");
        assertEquals(0, adapters.get("NOTIFY").calls.get());
        List<SoarApproval> aps = approvals(exec.getId());
        assertEquals(1, aps.size());
        SoarApproval ap = aps.get(0);
        assertEquals(SoarApproval.STATUS_PENDING, ap.getStatus());
        assertEquals("block", ap.getNodeKey());
        assertEquals("HIGH", ap.getRiskLevel());
        assertEquals("203.0.113.9", ap.getTarget());
        assertEquals("封禁IP", ap.getActionName());
        assertTrue(ap.getReason().contains("高危动作需人工审批"));
        assertEquals("alice", ap.getRequestedBy());
        assertNotNull(ap.getExpireTime());
        assertEquals(SoarNodeRun.STATUS_WAITING_APPROVAL, runOf(exec.getId(), "block").getStatus());

        // 审批通过（不同用户）
        SoarApproval decided = engine.decide(ap.getId(), true, "确认封禁", "bob");
        assertEquals(SoarApproval.STATUS_APPROVED, decided.getStatus());
        assertEquals("bob", decided.getDecidedBy());
        assertEquals("确认封禁", decided.getDecideRemark());
        assertNotNull(decided.getDecideTime());

        SoarExecution done = store.executionMapper().selectById(exec.getId());
        assertEquals(SoarExecution.STATUS_SUCCEEDED, done.getStatus());
        assertEquals(1, adapters.get("BLOCK_IP").calls.get());
        assertFalse(adapters.get("BLOCK_IP").contexts.get(0).dryRun());
        assertEquals(1, adapters.get("NOTIFY").calls.get());
        List<SoarNodeRun> trace = runs(exec.getId());
        // 审批等待与执行复用同一条节点记录
        assertEquals(1, trace.stream().filter(r -> "block".equals(r.getNodeKey())).count());
        assertEquals(SoarNodeRun.STATUS_SUCCEEDED, runOf(exec.getId(), "block").getStatus());
        assertEquals(SoarNodeRun.STATUS_SUCCEEDED, runOf(exec.getId(), "notify").getStatus());
        // 已审批标记持久化
        assertTrue(engine.readRuntime(done).approved.contains("block"));
    }

    @Test
    void approvalCannotBeDecidedByInitiatorOrTwice() {
        catalogAction(1L, "封禁IP", "BLOCK_IP", "HIGH", 1);
        catalogAction(2L, "发通知", "NOTIFY", "LOW", 1);
        SoarPlaybook pb = savePlaybook("pb-sod", COND_BLOCK_NOTIFY);
        SoarExecution exec = start(pb, false);
        SoarApproval ap = approvals(exec.getId()).get(0);

        IllegalArgumentException sod = assertThrows(IllegalArgumentException.class,
                () -> engine.decide(ap.getId(), true, "自己批", "alice"));
        assertTrue(sod.getMessage().contains("审批人不能与发起人相同"));
        assertEquals(SoarApproval.STATUS_PENDING, store.approvalMapper().selectById(ap.getId()).getStatus());

        engine.decide(ap.getId(), true, "ok", "bob");
        IllegalArgumentException again = assertThrows(IllegalArgumentException.class,
                () -> engine.decide(ap.getId(), false, "重复", "carol"));
        assertTrue(again.getMessage().contains("已处理"));
        assertThrows(IllegalArgumentException.class, () -> engine.decide(999999L, true, "", "bob"));
    }

    @Test
    void approvalRejectRunsNodeCompensationAndFails() {
        catalogAction(1L, "封禁IP", "BLOCK_IP", "HIGH", 1);
        catalogAction(2L, "发通知", "NOTIFY", "LOW", 1);
        String graph = """
                {"start":"check","nodes":[
                  {"key":"check","type":"CONDITION","config":{"branches":[{"expr":"threatLevel >= 4","next":"block"}]},"next":"notify"},
                  {"key":"block","type":"ACTION","name":"封禁源IP","config":{"actionId":1},"next":"notify",
                   "compensate":{"actionType":"NOTIFY","name":"解封回滚","params":{"recipient":"netops"}}},
                  {"key":"notify","type":"ACTION","name":"通知","config":{"actionId":2}}
                ]}
                """;
        SoarPlaybook pb = savePlaybook("pb-reject", graph);
        SoarExecution exec = start(pb, false);
        SoarApproval ap = approvals(exec.getId()).get(0);

        engine.decide(ap.getId(), false, "证据不足", "bob");

        SoarExecution after = store.executionMapper().selectById(exec.getId());
        assertEquals(SoarExecution.STATUS_FAILED, after.getStatus());
        assertTrue(after.getErrorMsg().contains("审批被拒绝"));
        assertTrue(after.getErrorMsg().contains("证据不足"));
        assertEquals(SoarApproval.STATUS_REJECTED, store.approvalMapper().selectById(ap.getId()).getStatus());
        assertEquals(0, adapters.get("BLOCK_IP").calls.get(), "驳回后不得执行高危动作");
        // 主链路的下游通知节点不得执行；NOTIFY 仅被驳回节点（block）的补偿动作调用一次
        assertNull(runOf(exec.getId(), "notify"), "已驳回节点下游的通知不应执行");
        assertEquals(1, adapters.get("NOTIFY").calls.get(), "仅补偿动作应调用通知适配器");
        assertEquals("block#compensate", adapters.get("NOTIFY").contexts.get(0).nodeKey());
        assertEquals(SoarNodeRun.STATUS_REJECTED, runOf(exec.getId(), "block").getStatus());
        SoarNodeRun comp = runOf(exec.getId(), "block#compensate");
        assertNotNull(comp);
        assertEquals("COMPENSATE", comp.getNodeType());
        assertEquals(SoarNodeRun.STATUS_SUCCEEDED, comp.getStatus());
        assertTrue(comp.getInputJson().contains("NOTIFY"));
    }

    @Test
    void approvalRejectRoutesToFailureBranch() {
        catalogAction(1L, "封禁IP", "BLOCK_IP", "HIGH", 1);
        catalogAction(2L, "发通知", "NOTIFY", "LOW", 1);
        String graph = """
                {"start":"block","nodes":[
                  {"key":"block","type":"ACTION","name":"封禁源IP","config":{"actionId":1},
                   "next":"notify","nextOnFailure":"fallback"},
                  {"key":"notify","type":"ACTION","config":{"actionId":2}},
                  {"key":"fallback","type":"ACTION","name":"人工复核通知","config":{"actionType":"NOTIFY","params":{"recipient":"soc"}}}
                ]}
                """;
        SoarPlaybook pb = savePlaybook("pb-reject-branch", graph);
        SoarExecution exec = start(pb, false);
        engine.decide(approvals(exec.getId()).get(0).getId(), false, "先复核", "bob");

        SoarExecution after = store.executionMapper().selectById(exec.getId());
        assertEquals(SoarExecution.STATUS_SUCCEEDED, after.getStatus());
        assertEquals(0, adapters.get("BLOCK_IP").calls.get());
        assertEquals(1, adapters.get("NOTIFY").calls.get());
        assertEquals("fallback", adapters.get("NOTIFY").contexts.get(0).nodeKey());
        assertEquals(SoarNodeRun.STATUS_SUCCEEDED, runOf(exec.getId(), "fallback").getStatus());
    }

    @Test
    void approvalExpiryViaReaperFailsNode() {
        catalogAction(1L, "封禁IP", "BLOCK_IP", "HIGH", 1);
        catalogAction(2L, "发通知", "NOTIFY", "LOW", 1);
        SoarPlaybook pb = savePlaybook("pb-expire", COND_BLOCK_NOTIFY);
        SoarExecution exec = start(pb, false);
        SoarApproval ap = approvals(exec.getId()).get(0);
        // 模拟审批已过期
        store.approvals.get(ap.getId()).setExpireTime(LocalDateTime.now().minusMinutes(1));
        assertEquals(1, store.approvalMapper().selectExpired(LocalDateTime.now(), 10).size());

        engine.reap();

        SoarExecution after = store.executionMapper().selectById(exec.getId());
        assertEquals(SoarExecution.STATUS_FAILED, after.getStatus());
        assertTrue(after.getErrorMsg().contains("审批超时"));
        assertEquals(SoarApproval.STATUS_EXPIRED, store.approvalMapper().selectById(ap.getId()).getStatus());
        assertEquals("SYSTEM", store.approvalMapper().selectById(ap.getId()).getDecidedBy());
        assertEquals(SoarNodeRun.STATUS_TIMED_OUT, runOf(exec.getId(), "block").getStatus());
        assertEquals(0, adapters.get("BLOCK_IP").calls.get());
    }

    @Test
    void explicitApprovalNodeWaitsAndDryRunSkips() {
        catalogAction(2L, "发通知", "NOTIFY", "LOW", 1);
        String graph = """
                {"start":"a","nodes":[
                  {"key":"a","type":"ACTION","name":"通知A","config":{"actionType":"NOTIFY"},"next":"confirm"},
                  {"key":"confirm","type":"APPROVAL","name":"主管确认","config":{"reason":"封禁前确认","target":"${sourceIp}"},
                   "next":"b","timeoutSeconds":600},
                  {"key":"b","type":"ACTION","name":"通知B","config":{"actionType":"NOTIFY"}}
                ]}
                """;
        SoarPlaybook pb = savePlaybook("pb-approval", graph);

        SoarExecution exec = start(pb, false);
        assertEquals(SoarExecution.STATUS_WAITING_APPROVAL, exec.getStatus());
        assertEquals(1, adapters.get("NOTIFY").calls.get());
        SoarApproval ap = approvals(exec.getId()).get(0);
        assertEquals("confirm", ap.getNodeKey());
        assertEquals("NORMAL", ap.getRiskLevel());
        assertEquals("203.0.113.9", ap.getTarget());
        assertEquals("封禁前确认", ap.getReason());

        engine.decide(ap.getId(), true, "同意", "bob");
        SoarExecution done = store.executionMapper().selectById(exec.getId());
        assertEquals(SoarExecution.STATUS_SUCCEEDED, done.getStatus());
        assertEquals(2, adapters.get("NOTIFY").calls.get());
        assertEquals(SoarNodeRun.STATUS_SUCCEEDED, runOf(exec.getId(), "confirm").getStatus());
        assertTrue(runOf(exec.getId(), "confirm").getOutputJson().contains("bob"));

        // 演练模式：审批节点自动跳过并留痕
        SoarExecution dry = start(pb, true);
        assertEquals(SoarExecution.STATUS_SUCCEEDED, dry.getStatus());
        assertTrue(approvals(dry.getId()).isEmpty());
        SoarNodeRun confirmRun = runOf(dry.getId(), "confirm");
        assertEquals(SoarNodeRun.STATUS_SUCCEEDED, confirmRun.getStatus());
        assertTrue(confirmRun.getOutputJson().contains("autoApproved"));
    }

    // ==================== 重试 / 失败分支 / 补偿回滚 ====================

    @Test
    void retryThenSuccessAndExhaustedFailure() {
        List<Integer> attemptsAtFailure = new ArrayList<>();
        adapters.get("WEBHOOK").behavior = (def, ctx) -> {
            attemptsAtFailure.add(1);
            if (attemptsAtFailure.size() <= 2) {
                return ActionResult.fail("临时失败 #" + attemptsAtFailure.size());
            }
            return ActionResult.ok("第 " + attemptsAtFailure.size() + " 次成功", "req", "resp");
        };
        String graph = """
                {"start":"hook","nodes":[
                  {"key":"hook","type":"ACTION","name":"回调","config":{"actionType":"WEBHOOK","url":"https://hook.example.com/x"},
                   "retry":{"max":2,"intervalSeconds":0}}
                ]}
                """;
        SoarPlaybook pb = savePlaybook("pb-retry", graph);
        SoarExecution exec = start(pb, true);
        assertEquals(SoarExecution.STATUS_SUCCEEDED, exec.getStatus());
        SoarNodeRun run = runOf(exec.getId(), "hook");
        assertEquals(3, run.getAttempt());
        assertEquals(3, adapters.get("WEBHOOK").calls.get());
        assertTrue(run.getOutputJson().contains("第 3 次成功"));

        attemptsAtFailure.clear();
        adapters.get("WEBHOOK").behavior = (def, ctx) -> ActionResult.fail("永久失败");
        String graph2 = """
                {"start":"hook","nodes":[
                  {"key":"hook","type":"ACTION","name":"回调","config":{"actionType":"WEBHOOK","url":"https://hook.example.com/x"},
                   "retry":{"max":1,"intervalSeconds":0}}
                ]}
                """;
        SoarPlaybook pb2 = savePlaybook("pb-retry-fail", graph2);
        SoarExecution failed = start(pb2, true);
        assertEquals(SoarExecution.STATUS_FAILED, failed.getStatus());
        assertEquals(2, runOf(failed.getId(), "hook").getAttempt());
        assertEquals(SoarNodeRun.STATUS_FAILED, runOf(failed.getId(), "hook").getStatus());
        assertTrue(failed.getErrorMsg().contains("永久失败"));
    }

    @Test
    void actionFailureRoutesToFailureBranch() {
        adapters.get("WEBHOOK").behavior = (def, ctx) -> ActionResult.fail("下游 500");
        String graph = """
                {"start":"hook","nodes":[
                  {"key":"hook","type":"ACTION","name":"回调","config":{"actionType":"WEBHOOK","url":"https://hook.example.com/x"},
                   "next":"ok","nextOnFailure":"fb"},
                  {"key":"ok","type":"ACTION","config":{"actionType":"NOTIFY"}},
                  {"key":"fb","type":"ACTION","name":"失败告警","config":{"actionType":"NOTIFY","params":{"recipient":"oncall"}}}
                ]}
                """;
        SoarPlaybook pb = savePlaybook("pb-fb", graph);
        SoarExecution exec = start(pb, true);

        assertEquals(SoarExecution.STATUS_SUCCEEDED, exec.getStatus());
        assertEquals(1, adapters.get("WEBHOOK").calls.get());
        assertEquals(1, adapters.get("NOTIFY").calls.get());
        assertEquals("fb", adapters.get("NOTIFY").contexts.get(0).nodeKey());
        assertEquals(SoarNodeRun.STATUS_FAILED, runOf(exec.getId(), "hook").getStatus());
        assertEquals(SoarNodeRun.STATUS_SUCCEEDED, runOf(exec.getId(), "fb").getStatus());
        assertNull(runOf(exec.getId(), "ok"));
    }

    @Test
    void rollbackCompensationRunsInReverseOrderOnce() {
        // a 成功且声明补偿；b 失败且自身也有补偿
        adapters.get("WEBHOOK").behavior = (def, ctx) -> {
            if ("b".equals(ctx.nodeKey())) {
                return ActionResult.fail("b 执行失败");
            }
            return ActionResult.ok("a 成功", "req", "resp");
        };
        String graph = """
                {"start":"a","nodes":[
                  {"key":"a","type":"ACTION","name":"动作A","config":{"actionType":"WEBHOOK","url":"https://a.example.com"},"next":"b",
                   "compensate":{"actionType":"NOTIFY","name":"撤销A","params":{"recipient":"undo-a"}}},
                  {"key":"b","type":"ACTION","name":"动作B","config":{"actionType":"WEBHOOK","url":"https://b.example.com"},"next":"c",
                   "compensate":{"actionType":"NOTIFY","name":"撤销B","params":{"recipient":"undo-b"}}},
                  {"key":"c","type":"ACTION","name":"动作C","config":{"actionType":"NOTIFY"}}
                ]}
                """;
        SoarPlaybook pb = savePlaybook("pb-rollback", graph);
        SoarExecution exec = start(pb, true);

        assertEquals(SoarExecution.STATUS_FAILED, exec.getStatus());
        assertTrue(exec.getErrorMsg().contains("b 执行失败"));
        assertNull(runOf(exec.getId(), "c"), "b 失败后不应执行 c");
        List<SoarNodeRun> trace = runs(exec.getId());
        List<String> compKeys = trace.stream().filter(r -> "COMPENSATE".equals(r.getNodeType()))
                .map(SoarNodeRun::getNodeKey).toList();
        assertEquals(List.of("b#compensate", "a#compensate"), compKeys);
        assertTrue(trace.stream().filter(r -> "COMPENSATE".equals(r.getNodeType()))
                .allMatch(r -> SoarNodeRun.STATUS_SUCCEEDED.equals(r.getStatus())));
        // 通知适配器仅用于两笔补偿，顺序：先撤销失败节点 B，再逆序回滚 A
        assertEquals(2, adapters.get("NOTIFY").calls.get());
        assertEquals("b#compensate", adapters.get("NOTIFY").contexts.get(0).nodeKey());
        assertEquals("a#compensate", adapters.get("NOTIFY").contexts.get(1).nodeKey());
        assertEquals("撤销B", adapters.get("NOTIFY").defs.get(0).name);
        assertEquals("撤销A", adapters.get("NOTIFY").defs.get(1).name);
        // 补偿栈标记已补偿，避免重复
        PlaybookEngine.RuntimeState rt = engine.readRuntime(store.executionMapper().selectById(exec.getId()));
        assertTrue(rt.compensated.containsAll(List.of("a", "b")));
    }

    @Test
    void compensationFailureIsReportedButRollbackContinues() {
        // 节点 a 成功、节点 b 失败；回滚 a 时补偿动作失败，需在错误信息里报告但继续执行其余回滚
        adapters.get("WEBHOOK").behavior = (def, ctx) -> {
            if ("b".equals(ctx.nodeKey())) {
                return ActionResult.fail("boom");
            }
            return ActionResult.ok("ok", "req", "resp");
        };
        adapters.get("NOTIFY").behavior = (def, ctx) -> {
            if (def.name != null && def.name.contains("撤销A")) {
                return ActionResult.fail("补偿接口不可用");
            }
            return ActionResult.ok("ok", "r", "r");
        };
        String graph = """
                {"start":"a","nodes":[
                  {"key":"a","type":"ACTION","name":"动作A","config":{"actionType":"WEBHOOK","url":"https://a.example.com"},"next":"b",
                   "compensate":{"actionType":"NOTIFY","name":"撤销A"}},
                  {"key":"b","type":"ACTION","name":"动作B","config":{"actionType":"WEBHOOK","url":"https://b.example.com"},
                   "compensate":{"actionType":"NOTIFY","name":"撤销B"}}
                ]}
                """;
        SoarPlaybook pb = savePlaybook("pb-comp-fail", graph);
        SoarExecution exec = start(pb, true);
        assertEquals(SoarExecution.STATUS_FAILED, exec.getStatus());
        assertTrue(exec.getErrorMsg().contains("回滚补偿失败: a"));
        assertEquals(SoarNodeRun.STATUS_FAILED, runOf(exec.getId(), "a#compensate").getStatus());
        assertEquals(SoarNodeRun.STATUS_SUCCEEDED, runOf(exec.getId(), "b#compensate").getStatus());
    }

    // ==================== WAIT / 超时 ====================

    @Test
    void waitPausesThenReaperResumes() {
        String graph = """
                {"start":"wait","nodes":[
                  {"key":"wait","type":"WAIT","name":"等待 60 秒","config":{"seconds":60},"next":"notify"},
                  {"key":"notify","type":"ACTION","config":{"actionType":"NOTIFY"}}
                ]}
                """;
        SoarPlaybook pb = savePlaybook("pb-wait", graph);
        SoarExecution exec = start(pb, true);

        assertEquals(SoarExecution.STATUS_WAITING, exec.getStatus());
        assertNotNull(exec.getResumeAt());
        assertEquals(0, adapters.get("NOTIFY").calls.get());
        SoarNodeRun waitRun = runOf(exec.getId(), "wait");
        assertEquals(SoarNodeRun.STATUS_WAITING, waitRun.getStatus());
        assertNotNull(waitRun.getResumeAt());

        // 未到点：reaper 不应恢复
        engine.reap();
        assertEquals(SoarExecution.STATUS_WAITING, store.executionMapper().selectById(exec.getId()).getStatus());

        // 快进到点
        LocalDateTime past = LocalDateTime.now().minusSeconds(1);
        store.executions.get(exec.getId()).setResumeAt(past);
        store.nodeRuns.get(waitRun.getId()).setResumeAt(past);
        engine.reap();

        SoarExecution done = store.executionMapper().selectById(exec.getId());
        assertEquals(SoarExecution.STATUS_SUCCEEDED, done.getStatus());
        assertNull(done.getResumeAt());
        assertEquals(SoarNodeRun.STATUS_SUCCEEDED, runOf(exec.getId(), "wait").getStatus());
        assertEquals(1, adapters.get("NOTIFY").calls.get());
    }

    @Test
    void executionTimeoutMarksWaitingNodesAndRollsBack() {
        catalogAction(2L, "发通知", "NOTIFY", "LOW", 1);
        String graph = """
                {"start":"a","nodes":[
                  {"key":"a","type":"ACTION","name":"通知A","config":{"actionType":"NOTIFY"},"next":"wait",
                   "compensate":{"actionType":"NOTIFY","name":"撤销A"}},
                  {"key":"wait","type":"WAIT","config":{"seconds":600}}
                ]}
                """;
        SoarPlaybook pb = savePlaybook("pb-timeout", graph);
        SoarExecution exec = start(pb, true);
        assertEquals(SoarExecution.STATUS_WAITING, exec.getStatus());

        // 模拟执行级超时
        store.executions.get(exec.getId()).setDeadline(LocalDateTime.now().minusSeconds(1));
        engine.reap();

        SoarExecution after = store.executionMapper().selectById(exec.getId());
        assertEquals(SoarExecution.STATUS_FAILED, after.getStatus());
        assertTrue(after.getErrorMsg().contains("执行超时"));
        assertEquals(SoarNodeRun.STATUS_TIMED_OUT, runOf(exec.getId(), "wait").getStatus());
        SoarNodeRun comp = runOf(exec.getId(), "a#compensate");
        assertNotNull(comp);
        assertEquals(SoarNodeRun.STATUS_SUCCEEDED, comp.getStatus());
        assertEquals(2, adapters.get("NOTIFY").calls.get());
    }

    // ==================== 并行 ====================

    @Test
    void parallelBranchesRunAndMergeOutputs() {
        adapters.get("WEBHOOK").behavior = (def, ctx) -> ActionResult.ok("webhook ok", "r", "r", Map.of("hookDone", "yes"));
        adapters.get("NOTIFY").behavior = (def, ctx) -> ActionResult.ok("notify ok", "r", "r",
                Map.of("notif_" + ctx.nodeKey(), "sent"));
        String graph = """
                {"start":"p","nodes":[
                  {"key":"p","type":"PARALLEL","name":"并行处置","config":{"branches":["b1","b2"]},"next":"join"},
                  {"key":"b1","type":"ACTION","name":"分支1通知","config":{"actionType":"NOTIFY"},"next":"join"},
                  {"key":"b2","type":"ACTION","name":"分支2回调","config":{"actionType":"WEBHOOK","url":"https://x.example.com"},"next":"join"},
                  {"key":"join","type":"ACTION","name":"汇合通知","config":{"actionType":"NOTIFY"}}
                ]}
                """;
        SoarPlaybook pb = savePlaybook("pb-parallel", graph);
        SoarExecution exec = start(pb, true);

        assertEquals(SoarExecution.STATUS_SUCCEEDED, exec.getStatus());
        Map<String, Object> ctx = engine.readContext(exec);
        assertEquals("sent", ctx.get("notif_b1"));
        assertEquals("yes", ctx.get("hookDone"));
        assertEquals("sent", ctx.get("notif_join"));
        List<SoarNodeRun> trace = runs(exec.getId());
        assertEquals(SoarNodeRun.STATUS_SUCCEEDED, runOf(exec.getId(), "p").getStatus());
        assertEquals("PARALLEL", runOf(exec.getId(), "p").getNodeType());
        assertEquals(SoarNodeRun.STATUS_SUCCEEDED, runOf(exec.getId(), "b1").getStatus());
        assertEquals(SoarNodeRun.STATUS_SUCCEEDED, runOf(exec.getId(), "b2").getStatus());
        assertEquals(SoarNodeRun.STATUS_SUCCEEDED, runOf(exec.getId(), "join").getStatus());
        assertTrue(trace.stream().anyMatch(r -> "b1".equals(r.getNodeKey())));
        assertTrue(trace.stream().anyMatch(r -> "b2".equals(r.getNodeKey())));
    }

    @Test
    void parallelBranchFailureRoutesToFailureBranch() {
        adapters.get("WEBHOOK").behavior = (def, ctx) -> ActionResult.fail("分支2失败");
        String graph = """
                {"start":"p","nodes":[
                  {"key":"p","type":"PARALLEL","name":"并行","config":{"branches":["b1","b2"]},"next":"join","nextOnFailure":"recover"},
                  {"key":"b1","type":"ACTION","config":{"actionType":"NOTIFY"},"next":"join"},
                  {"key":"b2","type":"ACTION","config":{"actionType":"WEBHOOK","url":"https://x.example.com"},"next":"join"},
                  {"key":"join","type":"ACTION","config":{"actionType":"NOTIFY"}},
                  {"key":"recover","type":"ACTION","name":"失败补偿通知","config":{"actionType":"NOTIFY"}}
                ]}
                """;
        SoarPlaybook pb = savePlaybook("pb-parallel-fail", graph);
        SoarExecution exec = start(pb, true);

        assertEquals(SoarExecution.STATUS_SUCCEEDED, exec.getStatus());
        assertEquals(SoarNodeRun.STATUS_FAILED, runOf(exec.getId(), "p").getStatus());
        assertEquals(SoarNodeRun.STATUS_FAILED, runOf(exec.getId(), "b2").getStatus());
        assertEquals(SoarNodeRun.STATUS_SUCCEEDED, runOf(exec.getId(), "recover").getStatus());
        assertNull(runOf(exec.getId(), "join"));
        assertTrue(runOf(exec.getId(), "p").getErrorMsg().contains("b2"));
    }

    @Test
    void parallelTimeoutMarksTimedOut() {
        adapters.get("WEBHOOK").behavior = (def, ctx) -> {
            try {
                Thread.sleep(1500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return ActionResult.ok("late", "r", "r");
        };
        String graph = """
                {"start":"p","nodes":[
                  {"key":"p","type":"PARALLEL","name":"并行","config":{"branches":["b1","b2"]},"next":"join","timeoutSeconds":1},
                  {"key":"b1","type":"ACTION","config":{"actionType":"NOTIFY"},"next":"join"},
                  {"key":"b2","type":"ACTION","config":{"actionType":"WEBHOOK","url":"https://x.example.com"},"next":"join"},
                  {"key":"join","type":"ACTION","config":{"actionType":"NOTIFY"}}
                ]}
                """;
        SoarPlaybook pb = savePlaybook("pb-parallel-timeout", graph);
        SoarExecution exec = start(pb, true);

        assertEquals(SoarExecution.STATUS_FAILED, exec.getStatus());
        assertTrue(exec.getErrorMsg().contains("并行分支执行超时"));
        assertEquals(SoarNodeRun.STATUS_TIMED_OUT, runOf(exec.getId(), "p").getStatus());
        assertNull(runOf(exec.getId(), "join"));
    }

    // ==================== 子流程 ====================

    @Test
    void subPlaybookRunsAndMergesOutputs() {
        SoarPlaybook child = savePlaybook("pb-child", """
                {"start":"n","nodes":[
                  {"key":"n","type":"ACTION","name":"子流程通知","config":{"actionType":"NOTIFY"}}
                ]}
                """);
        SoarPlaybook parent = savePlaybook("pb-parent", """
                {"start":"s","nodes":[
                  {"key":"s","type":"SUBPLAYBOOK","name":"调用子流程","config":{"playbookCode":"pb-child"},"next":"after"},
                  {"key":"after","type":"ACTION","name":"后续回调","config":{"actionType":"WEBHOOK","url":"https://x.example.com"}}
                ]}
                """);

        SoarExecution exec = start(parent, true);

        assertEquals(SoarExecution.STATUS_SUCCEEDED, exec.getStatus());
        assertEquals(2, store.executions.size());
        SoarExecution childExec = store.executions.values().stream()
                .filter(e -> "pb-child".equals(e.getPlaybookCode())).findFirst().orElseThrow();
        assertEquals(SoarExecution.STATUS_SUCCEEDED, childExec.getStatus());
        assertEquals(exec.getId(), childExec.getParentExecutionId());
        assertEquals("s", childExec.getParentNodeKey());
        assertEquals(1, childExec.getDepth());
        assertEquals("SUBPB", childExec.getTriggerType());
        assertEquals(1, childExec.getDryRun());
        // 子流程产出回传父上下文
        assertTrue(engine.readContext(exec).containsKey("done_n"));
        assertTrue(engine.readContext(exec).containsKey("done_after"));
        SoarNodeRun subRun = runOf(exec.getId(), "s");
        assertEquals(SoarNodeRun.STATUS_SUCCEEDED, subRun.getStatus());
        assertTrue(subRun.getOutputJson().contains(String.valueOf(childExec.getId())));
        assertEquals(1, adapters.get("NOTIFY").calls.get());
        assertEquals(1, adapters.get("WEBHOOK").calls.get());
    }

    @Test
    void subPlaybookFailureRoutesToParentFailureBranch() {
        adapters.get("WEBHOOK").behavior = (def, ctx) -> {
            if ("c1".equals(ctx.nodeKey())) {
                return ActionResult.fail("子流程动作失败");
            }
            return ActionResult.ok("ok", "r", "r");
        };
        savePlaybook("pb-child-fail", """
                {"start":"c1","nodes":[{"key":"c1","type":"ACTION","config":{"actionType":"WEBHOOK","url":"https://x.example.com"}}]}
                """);
        SoarPlaybook parent = savePlaybook("pb-parent-fail", """
                {"start":"s","nodes":[
                  {"key":"s","type":"SUBPLAYBOOK","config":{"playbookCode":"pb-child-fail"},"next":"after","nextOnFailure":"fb"},
                  {"key":"after","type":"ACTION","config":{"actionType":"NOTIFY"}},
                  {"key":"fb","type":"ACTION","name":"子流程失败通知","config":{"actionType":"NOTIFY"}}
                ]}
                """);
        SoarExecution exec = start(parent, true);

        assertEquals(SoarExecution.STATUS_SUCCEEDED, exec.getStatus());
        assertEquals(SoarNodeRun.STATUS_FAILED, runOf(exec.getId(), "s").getStatus());
        assertTrue(runOf(exec.getId(), "s").getErrorMsg().contains("子流程FAILED"));
        assertEquals("fb", adapters.get("NOTIFY").contexts.get(0).nodeKey());
        assertNull(runOf(exec.getId(), "after"));
    }

    @Test
    void subPlaybookWithApprovalResumesParent() {
        catalogAction(1L, "封禁IP", "BLOCK_IP", "HIGH", 1);
        savePlaybook("pb-child-approval", """
                {"start":"block","nodes":[
                  {"key":"block","type":"ACTION","name":"封禁IP","config":{"actionId":1},"next":"n"},
                  {"key":"n","type":"ACTION","name":"子通知","config":{"actionType":"NOTIFY"}}
                ]}
                """);
        SoarPlaybook parent = savePlaybook("pb-parent-approval", """
                {"start":"s","nodes":[
                  {"key":"s","type":"SUBPLAYBOOK","config":{"playbookCode":"pb-child-approval"},"next":"after"},
                  {"key":"after","type":"ACTION","name":"父后续通知","config":{"actionType":"NOTIFY"}}
                ]}
                """);

        SoarExecution pExec = start(parent, false);
        assertEquals(SoarExecution.STATUS_WAITING, pExec.getStatus());
        SoarExecution childExec = store.executions.values().stream()
                .filter(e -> "pb-child-approval".equals(e.getPlaybookCode())).findFirst().orElseThrow();
        assertEquals(SoarExecution.STATUS_WAITING_APPROVAL, childExec.getStatus());
        assertEquals(0, adapters.get("BLOCK_IP").calls.get());
        assertEquals(0, adapters.get("NOTIFY").calls.get());
        SoarApproval ap = approvals(childExec.getId()).get(0);

        engine.decide(ap.getId(), true, "同意封禁", "bob");

        assertEquals(SoarExecution.STATUS_SUCCEEDED, store.executionMapper().selectById(childExec.getId()).getStatus());
        SoarExecution finalParent = store.executionMapper().selectById(pExec.getId());
        assertEquals(SoarExecution.STATUS_SUCCEEDED, finalParent.getStatus());
        assertEquals(1, adapters.get("BLOCK_IP").calls.get());
        assertEquals(2, adapters.get("NOTIFY").calls.get());
        assertEquals("n", adapters.get("NOTIFY").contexts.get(0).nodeKey());
        assertEquals("after", adapters.get("NOTIFY").contexts.get(1).nodeKey());
        assertEquals(SoarNodeRun.STATUS_SUCCEEDED, runOf(pExec.getId(), "s").getStatus());
    }

    @Test
    void subPlaybookDepthLimitIsEnforced() {
        props.setMaxDepth(1);
        savePlaybook("pb-l3", "{\"start\":\"n\",\"nodes\":[{\"key\":\"n\",\"type\":\"ACTION\",\"config\":{\"actionType\":\"NOTIFY\"}}]}");
        savePlaybook("pb-l2", "{\"start\":\"s\",\"nodes\":[{\"key\":\"s\",\"type\":\"SUBPLAYBOOK\",\"config\":{\"playbookCode\":\"pb-l3\"}}]}");
        SoarPlaybook p1 = savePlaybook("pb-l1", "{\"start\":\"s\",\"nodes\":[{\"key\":\"s\",\"type\":\"SUBPLAYBOOK\",\"config\":{\"playbookCode\":\"pb-l2\"}}]}");

        SoarExecution exec = start(p1, true);

        assertEquals(SoarExecution.STATUS_FAILED, exec.getStatus());
        assertTrue(exec.getErrorMsg().contains("子流程"));
        SoarExecution l2 = store.executions.values().stream().filter(e -> "pb-l2".equals(e.getPlaybookCode()))
                .findFirst().orElseThrow();
        assertEquals(SoarExecution.STATUS_FAILED, store.executionMapper().selectById(l2.getId()).getStatus());
        assertTrue(store.executions.values().stream().noneMatch(e -> "pb-l3".equals(e.getPlaybookCode())));
        assertTrue(runOf(l2.getId(), "s").getErrorMsg().contains("嵌套超过上限"));
    }

    // ==================== 取消 / 自动触发 ====================

    @Test
    void cancelWaitingExecutionClosesPendingApproval() {
        catalogAction(1L, "封禁IP", "BLOCK_IP", "HIGH", 1);
        catalogAction(2L, "发通知", "NOTIFY", "LOW", 1);
        SoarPlaybook pb = savePlaybook("pb-cancel", COND_BLOCK_NOTIFY);
        SoarExecution exec = start(pb, false);
        assertEquals(1, store.approvalMapper().countPending());

        SoarExecution cancelled = engine.cancel(exec.getId(), "admin");
        assertEquals(SoarExecution.STATUS_CANCELLED, cancelled.getStatus());
        assertTrue(cancelled.getErrorMsg().contains("人工取消"));
        assertEquals(0, store.approvalMapper().countPending());
        assertEquals(SoarApproval.STATUS_CANCELLED, approvals(exec.getId()).get(0).getStatus());
        assertEquals(SoarNodeRun.STATUS_CANCELLED, runOf(exec.getId(), "block").getStatus());
        assertThrows(IllegalArgumentException.class, () -> engine.cancel(exec.getId(), "admin"));
        assertThrows(IllegalArgumentException.class, () -> engine.cancel(888888L, "admin"));
    }

    @Test
    void onAlertMatchesAutoPlaybooksAndRespectsSwitch() {
        catalogAction(2L, "发通知", "NOTIFY", "LOW", 1);
        String simple = "{\"start\":\"n\",\"nodes\":[{\"key\":\"n\",\"type\":\"ACTION\",\"config\":{\"actionType\":\"NOTIFY\"}}]}";
        SoarPlaybook match = savePlaybook("auto-match", simple);
        match.setEnabled(1);
        match.setAutoExecute(1);
        match.setTriggerMinLevel(4);
        match.setTriggerAlertType("暴力破解,SQL注入");
        match.setDryRun(1);
        store.playbookMapper().updateById(match);

        SoarPlaybook noAuto = savePlaybook("auto-noauto", simple);
        noAuto.setAutoExecute(0);
        store.playbookMapper().updateById(noAuto);
        SoarPlaybook disabled = savePlaybook("auto-disabled", simple);
        disabled.setAutoExecute(1);
        disabled.setEnabled(0);
        store.playbookMapper().updateById(disabled);
        SoarPlaybook highOnly = savePlaybook("auto-high", simple);
        highOnly.setAutoExecute(1);
        highOnly.setTriggerMinLevel(5);
        highOnly.setTriggerAlertType("数据泄露");
        store.playbookMapper().updateById(highOnly);

        alert.setThreatLevel(4);
        alert.setAlertType("暴力破解");
        engine.onAlert(alert);

        ArgumentCaptor<Runnable> cap = ArgumentCaptor.forClass(Runnable.class);
        verify(alertPool, times(1)).submit(cap.capture());
        cap.getValue().run();

        assertEquals(1, store.executions.size());
        SoarExecution exec = store.executions.values().iterator().next();
        assertEquals("auto-match", exec.getPlaybookCode());
        assertEquals("AUTO", exec.getTriggerType());
        assertEquals("SYSTEM", exec.getOperator());
        assertEquals(1, exec.getDryRun(), "演练剧本自动触发应使用剧本 dry_run=1");
        assertEquals(SoarExecution.STATUS_SUCCEEDED, exec.getStatus());

        // 关闭总开关后不再触发
        props.setEnabled(false);
        engine.onAlert(alert);
        verify(alertPool, times(1)).submit(any(Runnable.class));
    }

    @Test
    void invalidGraphFailsFastOnStart() {
        SoarPlaybook pb = savePlaybook("pb-bad", "{not-json");
        assertThrows(IllegalArgumentException.class, () -> engine.start(pb, alert, "MANUAL", true, "alice"));
        SoarPlaybook noStart = savePlaybook("pb-nostart", "{\"start\":\"ghost\",\"nodes\":[{\"key\":\"n\",\"type\":\"ACTION\",\"config\":{\"actionType\":\"NOTIFY\"}}]}");
        assertThrows(IllegalArgumentException.class, () -> engine.start(noStart, alert, "MANUAL", true, "alice"));
        // 动作引用不存在：运行期节点失败（不抛异常）
        SoarPlaybook badAction = savePlaybook("pb-bad-action", "{\"start\":\"n\",\"nodes\":[{\"key\":\"n\",\"type\":\"ACTION\",\"config\":{\"actionId\":777}}]}");
        SoarExecution exec = engine.start(badAction, alert, "MANUAL", true, "alice");
        assertEquals(SoarExecution.STATUS_FAILED, exec.getStatus());
        assertTrue(runOf(exec.getId(), "n").getErrorMsg().contains("动作不存在"));
    }

    // ==================== V3 双人复核 / B1 并发幂等 / B2 抢占 ====================

    @Test
    void dualApprovalRequiresTwoDistinctApprovers() {
        props.setHighRiskRequiredApprovals(2);
        catalogAction(1L, "封禁IP", "BLOCK_IP", "HIGH", 1);
        catalogAction(2L, "发通知", "NOTIFY", "LOW", 1);
        SoarPlaybook pb = savePlaybook("pb-dual", COND_BLOCK_NOTIFY);
        SoarExecution exec = start(pb, false);

        assertEquals(SoarExecution.STATUS_WAITING_APPROVAL, exec.getStatus());
        List<SoarApproval> aps = approvals(exec.getId());
        assertEquals(2, aps.size(), "双人复核应生成两张待审批单");
        long first = aps.get(0).getId();
        long second = aps.get(1).getId();

        // 第一位审批人通过：只记一票，不执行高危动作
        engine.decide(first, true, "第一票", "bob");
        assertEquals(SoarExecution.STATUS_WAITING_APPROVAL,
                store.executionMapper().selectById(exec.getId()).getStatus());
        assertEquals(0, adapters.get("BLOCK_IP").calls.get(), "仅一票不得执行高危动作");

        // 同一审批人再批另一张：拒绝（防一人占两票）
        IllegalArgumentException dup = assertThrows(IllegalArgumentException.class,
                () -> engine.decide(second, true, "自己再批一次", "bob"));
        assertTrue(dup.getMessage().contains("重复审批"));
        assertEquals(SoarApproval.STATUS_PENDING, store.approvalMapper().selectById(second).getStatus());

        // 第二位不同审批人通过：执行
        engine.decide(second, true, "第二票", "carol");
        SoarExecution done = store.executionMapper().selectById(exec.getId());
        assertEquals(SoarExecution.STATUS_SUCCEEDED, done.getStatus());
        assertEquals(1, adapters.get("BLOCK_IP").calls.get());
        assertEquals(1, adapters.get("NOTIFY").calls.get());
    }

    @Test
    void dualApprovalRejectBySecondApproverFailsAndClosesOtherTickets() {
        props.setHighRiskRequiredApprovals(2);
        catalogAction(1L, "封禁IP", "BLOCK_IP", "HIGH", 1);
        catalogAction(2L, "发通知", "NOTIFY", "LOW", 1);
        SoarPlaybook pb = savePlaybook("pb-dual-rej", COND_BLOCK_NOTIFY);
        SoarExecution exec = start(pb, false);
        List<SoarApproval> aps = approvals(exec.getId());
        engine.decide(aps.get(0).getId(), true, "ok", "bob");
        engine.decide(aps.get(1).getId(), false, "不同意封禁", "carol");

        SoarExecution done = store.executionMapper().selectById(exec.getId());
        assertEquals(SoarExecution.STATUS_FAILED, done.getStatus());
        assertEquals(0, adapters.get("BLOCK_IP").calls.get());
        // 待审批单全部终结，后续 reaper 不会再触发过期回滚
        assertEquals(0, store.approvalMapper().countPending());
        assertEquals(0, store.approvalMapper().selectExpired(LocalDateTime.now().plusDays(2), 10).size());
    }

    @Test
    void reapDoesNotDoubleAdvanceOrDoubleCompensate() {
        // 超时补偿只执行一次：第一次 reap 认领成功后，第二次 reap 因 claimTimeout 返回 0 跳过
        catalogAction(2L, "发通知", "NOTIFY", "LOW", 1);
        String graph = """
                {"start":"done","nodes":[
                  {"key":"done","type":"ACTION","name":"发通知","config":{"actionId":2},"next":"w","compensate":{"actionId":2}},
                  {"key":"w","type":"WAIT","name":"等待","config":{"seconds":3600},"next":null}
                ]}""";
        SoarPlaybook pb = savePlaybook("pb-claim", graph);
        SoarExecution exec = start(pb, false);
        assertEquals(SoarExecution.STATUS_WAITING, store.executionMapper().selectById(exec.getId()).getStatus());
        // 模拟执行级超时到期
        SoarExecution row = store.executions.get(exec.getId());
        row.setDeadline(LocalDateTime.now().minusSeconds(5));
        engine.reap();
        SoarExecution after = store.executionMapper().selectById(exec.getId());
        assertEquals(SoarExecution.STATUS_FAILED, after.getStatus());
        int callsAfterFirst = adapters.get("NOTIFY").calls.get();
        assertTrue(callsAfterFirst >= 1, "超时应触发补偿");
        // 第二次 reap：执行已终态，不应再重复推进/补偿
        engine.reap();
        assertEquals(callsAfterFirst, adapters.get("NOTIFY").calls.get(), "重复 reap 不得重复执行补偿");
    }

    @Test
    void concurrentDecideExecutesHighRiskActionOnlyOnce() throws Exception {
        catalogAction(1L, "封禁IP", "BLOCK_IP", "HIGH", 1);
        catalogAction(2L, "发通知", "NOTIFY", "LOW", 1);
        SoarPlaybook pb = savePlaybook("pb-concurrent-decide", COND_BLOCK_NOTIFY);
        SoarExecution exec = start(pb, false);
        SoarApproval ap = approvals(exec.getId()).get(0);

        java.util.concurrent.CyclicBarrier barrier = new java.util.concurrent.CyclicBarrier(2);
        java.util.concurrent.atomic.AtomicInteger ok = new java.util.concurrent.atomic.AtomicInteger();
        java.util.concurrent.atomic.AtomicInteger rejected = new java.util.concurrent.atomic.AtomicInteger();
        Runnable task = () -> {
            try {
                barrier.await();
                engine.decide(ap.getId(), true, "同意", "bob");
                ok.incrementAndGet();
            } catch (IllegalArgumentException e) {
                rejected.incrementAndGet();
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        };
        Thread t1 = new Thread(task, "decide-1");
        Thread t2 = new Thread(task, "decide-2");
        t1.start();
        t2.start();
        t1.join(10_000);
        t2.join(10_000);

        assertEquals(1, ok.get(), "同一审批单只能有一个决策成功");
        assertEquals(1, rejected.get(), "后到的决策必须被拒绝（审批已处理）");
        assertEquals(1, adapters.get("BLOCK_IP").calls.get(), "高危动作只执行一次");
        SoarExecution done = store.executionMapper().selectById(exec.getId());
        assertEquals(SoarExecution.STATUS_SUCCEEDED, done.getStatus());
        assertEquals(SoarApproval.STATUS_APPROVED, store.approvalMapper().selectById(ap.getId()).getStatus());
    }
}
