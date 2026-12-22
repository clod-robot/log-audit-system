package com.audit.soar;

import com.audit.concurrent.ThreadPoolManager;
import com.audit.entity.*;
import com.audit.mapper.*;
import com.audit.mybatis.IdGen;
import com.audit.soar.action.*;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.locks.ReentrantLock;

/**
 * SOAR 剧本执行引擎。
 *
 * <p>能力：DAG 节点（条件 / 动作 / 人工审批 / 等待 / 并行 / 子流程）、节点重试、节点与执行级超时、
 * 失败分支、补偿动作与失败回滚、高危动作强制审批、演练模式（只记录不发起外部调用/写入）。</p>
 *
 * <p>状态持久化：执行游标、已审批节点、补偿栈与子流程状态写入 soar_execution.runtime_json，
 * WAIT 到期 / 审批过期 / 执行超时由 {@link #reap()} 定时恢复（仅 web 进程），进程重启不丢挂起执行。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class PlaybookEngine {

    public static final String TRIGGER_AUTO = "AUTO";
    public static final String TRIGGER_MANUAL = "MANUAL";
    public static final String TRIGGER_SUBPB = "SUBPB";
    public static final String OPERATOR_SYSTEM = "SYSTEM";

    private static final int MAX_STEPS = 500;
    private static final int DEFAULT_PARALLEL_TIMEOUT_SECONDS = 60;
    private static final int DEFAULT_PLAYBOOK_TIMEOUT_SECONDS = 3600;

    private final SoarPlaybookMapper playbookMapper;
    private final SoarExecutionMapper executionMapper;
    private final SoarNodeRunMapper nodeRunMapper;
    private final SoarApprovalMapper approvalMapper;
    private final ResponseActionMapper actionMapper;
    private final SoarActionRegistry registry;
    private final SoarProperties props;
    private final ThreadPoolManager poolManager;
    private final ActionSecretService actionSecrets;
    /** B4：多表同步写库段的事务模板（单测手工构造时为 null，退化为逐条写） */
    @Autowired(required = false)
    private TransactionTemplate txTemplate;

    /**
     * 按执行 ID 分片的进程内互斥锁（B1）：同一执行的推进、审批决策、取消、超时与过期收尾全部串行化，
     * 避免并发审批/审批与超时竞态/取消与节点执行并发时重复执行高危动作（如重复封禁 IP）。
     * 固定 64 条纹数组，无清理竞态、无内存泄漏；跨实例安全由 DB 条件更新（CAS/抢占）保证。
     */
    private static final int LOCK_STRIPES = 64;
    private final ReentrantLock[] execLocks = createExecLocks();

    private static ReentrantLock[] createExecLocks() {
        ReentrantLock[] arr = new ReentrantLock[LOCK_STRIPES];
        for (int i = 0; i < arr.length; i++) {
            arr[i] = new ReentrantLock();
        }
        return arr;
    }

    private ReentrantLock lockOf(Long executionId) {
        long h = executionId == null ? 0L : executionId;
        return execLocks[(int) Math.floorMod(h, (long) LOCK_STRIPES)];
    }

    /** 取动作目录并解密密钥（库中为 AES-GCM 密文，历史明文无前缀原样返回） */
    /** 在事务内执行同步写库段；无事务模板（单测）时直接执行，异常原样抛出 */
    private void inTx(Runnable work) {
        TransactionTemplate tt = txTemplate;
        if (tt == null) {
            work.run();
            return;
        }
        tt.executeWithoutResult(status -> work.run());
    }

    private ResponseAction loadAction(Long id) {
        ResponseAction a = actionMapper.selectById(id);
        actionSecrets.decryptForUse(a);
        return a;
    }

    /** 原子认领执行超时：仅当执行仍活跃且已过 deadline 时置 FAILED 成功（多实例只有一个赢家） */
    private boolean claimTimeout(Long executionId) {
        return executionMapper.claimTimeout(executionId, LocalDateTime.now()) > 0;
    }

    // ==================== 运行态模型 ====================

    /** 持久化到 runtime_json 的引擎状态 */
    public static class RuntimeState {
        /** 启动时快照的剧本 DAG（剧本后续修改不影响在途执行与审批恢复） */
        public String graphJson;
        /** 当前节点 key；null 表示流程正常结束 */
        public String cursor;
        /** 已人工审批通过的高危动作节点 key */
        public List<String> approved = new ArrayList<>();
        /** 已成功且声明补偿的动作节点（按执行顺序） */
        public List<String> compensateStack = new ArrayList<>();
        /** 已执行过补偿的节点 key（避免重复补偿） */
        public List<String> compensated = new ArrayList<>();
        /** 高危动作节点已投通过票的审批人（节点 key → 审批人列表），用于双人复核计数（V3） */
        public Map<String, List<String>> approvers = new LinkedHashMap<>();
        /** 等待中的子流程 */
        public Sub sub;

        public static class Sub {
            public String node;
            public Long childExecutionId;

            public Sub() {
            }

            public Sub(String node, Long childExecutionId) {
                this.node = node;
                this.childExecutionId = childExecutionId;
            }
        }
    }

    private enum StepOutcome { CONTINUE, STOP }

    private record BranchOutcome(String start, boolean success, String summary, Map<String, Object> delta) {
    }

    // ==================== 对外入口 ====================

    /** 告警自动触发：匹配启用且 auto_execute=1 的剧本，异步执行（演练标记取剧本 dry_run） */
    public void onAlert(AlertEvent alert) {
        if (alert == null || !props.isEnabled()) {
            return;
        }
        try {
            List<SoarPlaybook> list = playbookMapper.selectAutoEnabled();
            if (list == null || list.isEmpty()) {
                return;
            }
            for (SoarPlaybook pb : list) {
                if (pb.getEnabled() != null && pb.getEnabled() != 1) {
                    continue;
                }
                if (pb.getTriggerMinLevel() != null
                        && (alert.getThreatLevel() == null || alert.getThreatLevel() < pb.getTriggerMinLevel())) {
                    continue;
                }
                if (!matchAlertType(pb.getTriggerAlertType(), alert.getAlertType())) {
                    continue;
                }
                boolean dry = pb.getDryRun() != null && pb.getDryRun() == 1;
                try {
                    SoarExecution exec = createExecution(pb, alert, TRIGGER_AUTO, dry, OPERATOR_SYSTEM, null, null, 0);
                    submit(() -> advance(exec.getId()));
                    log.info("剧本自动触发: {} -> 告警 {} (执行 #{}, dryRun={})",
                            pb.getPlaybookCode(), alert.getId(), exec.getId(), dry);
                } catch (Exception e) {
                    log.warn("剧本自动触发失败 {}: {}", pb.getPlaybookCode(), e.getMessage());
                }
            }
        } catch (Exception e) {
            log.warn("剧本自动触发匹配异常: {}", e.getMessage());
        }
    }

    /** 同步启动并推进到暂停/结束（单测与需要即时结果的场景使用） */
    public SoarExecution start(SoarPlaybook pb, AlertEvent alert, String triggerType, boolean dryRun, String operator) {
        SoarExecution exec = createExecution(pb, alert, triggerType, dryRun, operator, null, null, 0);
        advance(exec.getId());
        return executionMapper.selectById(exec.getId());
    }

    /** 异步启动（手动运行接口使用，立即返回执行记录） */
    public SoarExecution submitStart(SoarPlaybook pb, AlertEvent alert, String triggerType, boolean dryRun, String operator) {
        SoarExecution exec = createExecution(pb, alert, triggerType, dryRun, operator, null, null, 0);
        submit(() -> advance(exec.getId()));
        return exec;
    }

    /** 创建执行实例（不推进） */
    public SoarExecution createExecution(SoarPlaybook pb, AlertEvent alert, String triggerType, boolean dryRun,
                                         String operator, Long parentExecutionId, String parentNodeKey, int depth) {
        PlaybookGraph g = PlaybookGraph.parse(pb.getGraphJson());
        if (g.start == null || g.node(g.start) == null) {
            throw new IllegalArgumentException("剧本缺少有效起始节点");
        }
        LocalDateTime now = LocalDateTime.now();
        SoarExecution exec = new SoarExecution();
        exec.setId(IdGen.nextId());
        exec.setPlaybookId(pb.getId());
        exec.setPlaybookCode(pb.getPlaybookCode());
        exec.setPlaybookName(pb.getName());
        exec.setAlertId(alert == null ? null : alert.getId());
        exec.setTriggerType(triggerType == null ? TRIGGER_MANUAL : triggerType);
        exec.setStatus(SoarExecution.STATUS_RUNNING);
        exec.setDryRun(dryRun ? 1 : 0);
        exec.setOperator(operator == null || operator.isBlank() ? OPERATOR_SYSTEM : operator);
        exec.setParentExecutionId(parentExecutionId);
        exec.setParentNodeKey(parentNodeKey);
        exec.setDepth(depth);
        exec.setStartedAt(now);
        exec.setDeleted(0L);
        int timeout = pb.getTimeoutSeconds() == null ? DEFAULT_PLAYBOOK_TIMEOUT_SECONDS : pb.getTimeoutSeconds();
        if (timeout > 0) {
            exec.setDeadline(now.plusSeconds(timeout));
        }
        Map<String, Object> ctx = buildContext(pb, alert, exec.getOperator(), dryRun, exec.getId());
        exec.setContextJson(toJson(ctx));
        RuntimeState rt = new RuntimeState();
        rt.graphJson = pb.getGraphJson();
        rt.cursor = g.start;
        exec.setRuntimeJson(toJson(rt));
        executionMapper.insert(exec);
        return exec;
    }

    // ==================== 主循环 ====================

    /** 推进执行直到暂停（等待 / 待审批 / 子流程运行中）或终态；同一执行串行推进 */
    public void advance(Long executionId) {
        if (executionId == null) {
            return;
        }
        ReentrantLock lock = lockOf(executionId);
        lock.lock();
        try {
            advanceInternal(executionId);
        } finally {
            lock.unlock();
        }
    }

    /** 推进主循环（调用方须持有该执行的分片锁；ReentrantLock 可重入） */
    private void advanceInternal(Long executionId) {
        for (int step = 0; step < MAX_STEPS; step++) {
            SoarExecution exec = executionMapper.selectById(executionId);
            if (exec == null || isTerminal(exec.getStatus())) {
                return;
            }
            if (exec.getDeadline() != null && LocalDateTime.now().isAfter(exec.getDeadline())) {
                // 先 CAS 认领再收尾：多实例/并发推进只有一个推进者执行超时回滚
                if (claimTimeout(exec.getId())) {
                    timeoutExecution(exec);
                }
                return;
            }
            RuntimeState rt;
            PlaybookGraph g;
            try {
                rt = readRuntime(exec);
                g = PlaybookGraph.parse(rt.graphJson);
            } catch (Exception e) {
                failExecutionRaw(exec, "剧本快照解析失败: " + e.getMessage());
                return;
            }
            Map<String, Object> ctx = readContext(exec);
            ctx.put("executionId", exec.getId());
            ctx.put("dryRun", dryRun(exec));

            if (rt.sub != null) {
                boolean goOn = resolveSub(exec, g, rt, ctx);
                if (!goOn) {
                    return;
                }
                continue;
            }
            if (rt.cursor == null) {
                finishSuccess(exec, rt, ctx);
                return;
            }
            PlaybookGraph.Node node = g.node(rt.cursor);
            if (node == null) {
                failExecution(exec, g, rt, ctx, "节点不存在: " + rt.cursor);
                return;
            }
            StepOutcome outcome;
            switch (node.type) {
                case "CONDITION" -> outcome = doCondition(exec, g, rt, ctx, node);
                case "ACTION" -> outcome = doAction(exec, g, rt, ctx, node);
                case "APPROVAL" -> outcome = doApprovalNode(exec, g, rt, ctx, node);
                case "WAIT" -> outcome = doWait(exec, g, rt, ctx, node);
                case "PARALLEL" -> outcome = doParallel(exec, g, rt, ctx, node);
                case "SUBPLAYBOOK" -> outcome = doSub(exec, g, rt, ctx, node);
                default -> {
                    failExecution(exec, g, rt, ctx, "不支持的节点类型: " + node.type);
                    outcome = StepOutcome.STOP;
                }
            }
            if (outcome == StepOutcome.STOP) {
                return;
            }
        }
        SoarExecution exec = executionMapper.selectById(executionId);
        if (exec != null && !isTerminal(exec.getStatus())) {
            RuntimeState rt = safeRuntime(exec);
            failExecution(exec, safeGraph(rt), rt, safeContext(exec), "执行步数超过上限 " + MAX_STEPS + "（疑似环路）");
        }
    }

    // ==================== 节点：条件 ====================

    private StepOutcome doCondition(SoarExecution exec, PlaybookGraph g, RuntimeState rt, Map<String, Object> ctx,
                                    PlaybookGraph.Node node) {
        List<String> exprs = new ArrayList<>();
        for (PlaybookGraph.Branch b : node.branches) {
            exprs.add(b.expr);
        }
        Map<String, Object> input = new LinkedHashMap<>();
        input.put("branches", exprs);
        String matched = null;
        String chosen = node.next;
        try {
            for (PlaybookGraph.Branch b : node.branches) {
                if (ConditionEvaluator.evaluate(b.expr, ctx)) {
                    matched = b.expr;
                    chosen = b.next;
                    break;
                }
            }
        } catch (Exception e) {
            String msg = "条件求值失败: " + e.getMessage();
            SoarNodeRun run = beginRun(exec, node.key, "CONDITION", node.name, SoarNodeRun.STATUS_RUNNING, toJson(input));
            finishRun(run, SoarNodeRun.STATUS_FAILED, null, msg);
            return handleFailure(exec, g, rt, ctx, node, run, msg);
        }
        Map<String, Object> output = new LinkedHashMap<>();
        output.put("matched", matched == null ? "default" : matched);
        output.put("next", chosen == null ? "" : chosen);
        SoarNodeRun run = beginRun(exec, node.key, "CONDITION", node.name, SoarNodeRun.STATUS_RUNNING, toJson(input));
        finishRun(run, SoarNodeRun.STATUS_SUCCEEDED, toJson(output), null);
        rt.cursor = chosen;
        persist(exec, rt, ctx);
        return StepOutcome.CONTINUE;
    }

    // ==================== 节点：动作 ====================

    private StepOutcome doAction(SoarExecution exec, PlaybookGraph g, RuntimeState rt, Map<String, Object> ctx,
                                 PlaybookGraph.Node node) {
        ActionDef def;
        try {
            def = ActionDef.resolve(node.config, this::loadAction);
        } catch (IllegalArgumentException e) {
            SoarNodeRun run = beginRun(exec, node.key, "ACTION", node.name, SoarNodeRun.STATUS_RUNNING, null);
            finishRun(run, SoarNodeRun.STATUS_FAILED, null, e.getMessage());
            return handleFailure(exec, g, rt, ctx, node, run, e.getMessage());
        }
        String runName = limit(node.name + "（" + def.name + "）", 128);
        SoarNodeRun waiting = nodeRunMapper.selectLatestByStatus(exec.getId(), node.key, SoarNodeRun.STATUS_WAITING_APPROVAL);
        boolean dry = dryRun(exec);

        // 高危动作门控：未审批且非演练 → 生成审批单并暂停
        if (def.isHighRisk() && !dry && !rt.approved.contains(node.key)) {
            if (waiting != null) {
                exec.setStatus(SoarExecution.STATUS_WAITING_APPROVAL);
                persist(exec, rt, ctx);
                return StepOutcome.STOP;
            }
            SoarNodeRun run = beginRun(exec, node.key, "ACTION", runName, SoarNodeRun.STATUS_WAITING_APPROVAL,
                    actionInput(def, node, ctx));
            String target = limit(ActionTargets.of(def, ctx), 255);
            String reason = "高危动作需人工审批：" + def.name + "（操作对象：" + target + "）";
            int timeout = node.timeoutSeconds != null && node.timeoutSeconds > 0
                    ? node.timeoutSeconds : props.getApprovalTimeoutSeconds();
            // 双人复核：required=2 时生成两张待审批单，须两名不同审批人通过才执行
            int required = Math.max(1, props.getHighRiskRequiredApprovals());
            for (int i = 0; i < required; i++) {
                createApproval(exec, node, run, target, def.name, reason, "HIGH", timeout);
            }
            exec.setStatus(SoarExecution.STATUS_WAITING_APPROVAL);
            persist(exec, rt, ctx);
            return StepOutcome.STOP;
        }

        SoarNodeRun run;
        if (waiting != null && rt.approved.contains(node.key)) {
            // 审批通过后恢复执行：复用等待中的节点记录
            run = waiting;
            run.setStatus(SoarNodeRun.STATUS_RUNNING);
            run.setStartedAt(LocalDateTime.now());
            run.setAttempt(1);
            run.setErrorMsg(null);
            nodeRunMapper.updateById(run);
        } else {
            run = beginRun(exec, node.key, "ACTION", runName, SoarNodeRun.STATUS_RUNNING, actionInput(def, node, ctx));
        }

        SoarActionAdapter adapter = registry.get(def.actionType);
        if (adapter == null) {
            String msg = "不支持的动作类型: " + def.actionType;
            finishRun(run, SoarNodeRun.STATUS_FAILED, null, msg);
            return handleFailure(exec, g, rt, ctx, node, run, msg);
        }
        int maxRetry = node.retryMax == null ? 0 : Math.max(0, Math.min(PlaybookValidator.MAX_RETRY, node.retryMax));
        int interval = node.retryIntervalSeconds == null ? 0
                : Math.max(0, Math.min(PlaybookValidator.MAX_RETRY_INTERVAL_SECONDS, node.retryIntervalSeconds));
        ActionContext actx = new ActionContext(ctx, dry, exec.getId(), node.key, exec.getOperator());
        ActionResult result = null;
        int attempt = 0;
        for (attempt = 1; attempt <= maxRetry + 1; attempt++) {
            try {
                result = adapter.execute(def, actx);
            } catch (Exception e) {
                result = ActionResult.fail("动作执行异常: " + e.getMessage());
            }
            if (result != null && result.success()) {
                break;
            }
            if (attempt <= maxRetry && interval > 0) {
                try {
                    Thread.sleep(interval * 1000L);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
        run.setAttempt(Math.max(1, Math.min(attempt, maxRetry + 1)));
        if (result != null && result.success()) {
            Map<String, Object> output = new LinkedHashMap<>();
            output.put("summary", result.summary());
            if (result.requestPayload() != null) {
                output.put("request", limit(result.requestPayload(), 2000));
            }
            if (result.responsePayload() != null) {
                output.put("response", limit(result.responsePayload(), 2000));
            }
            if (result.outputs() != null && !result.outputs().isEmpty()) {
                output.put("outputs", result.outputs());
                ctx.putAll(result.outputs());
            }
            finishRun(run, SoarNodeRun.STATUS_SUCCEEDED, toJson(output), null);
            if (node.hasCompensate() && !rt.compensateStack.contains(node.key)) {
                rt.compensateStack.add(node.key);
            }
            rt.cursor = node.next;
            persist(exec, rt, ctx);
            return StepOutcome.CONTINUE;
        }
        String err = result == null ? "动作未执行" : result.summary();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("summary", err);
        if (result != null && result.requestPayload() != null) {
            out.put("request", limit(result.requestPayload(), 2000));
        }
        if (result != null && result.responsePayload() != null) {
            out.put("response", limit(result.responsePayload(), 2000));
        }
        finishRun(run, SoarNodeRun.STATUS_FAILED, toJson(out), err);
        return handleFailure(exec, g, rt, ctx, node, run, err);
    }

    // ==================== 节点：显式审批 ====================

    private StepOutcome doApprovalNode(SoarExecution exec, PlaybookGraph g, RuntimeState rt, Map<String, Object> ctx,
                                       PlaybookGraph.Node node) {
        if (dryRun(exec)) {
            Map<String, Object> input = new LinkedHashMap<>();
            input.put("reason", node.cfgString("reason"));
            SoarNodeRun run = beginRun(exec, node.key, "APPROVAL", node.name, SoarNodeRun.STATUS_RUNNING, toJson(input));
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", true);
            out.put("autoApproved", true);
            out.put("note", "演练模式跳过人工审批");
            finishRun(run, SoarNodeRun.STATUS_SUCCEEDED, toJson(out), null);
            rt.cursor = node.next;
            persist(exec, rt, ctx);
            return StepOutcome.CONTINUE;
        }
        SoarNodeRun waiting = nodeRunMapper.selectLatestByStatus(exec.getId(), node.key, SoarNodeRun.STATUS_WAITING_APPROVAL);
        if (waiting != null) {
            SoarApproval pending = approvalMapper.selectPending(exec.getId(), node.key);
            if (pending != null) {
                exec.setStatus(SoarExecution.STATUS_WAITING_APPROVAL);
                persist(exec, rt, ctx);
                return StepOutcome.STOP;
            }
            String msg = "等待中的审批记录不存在";
            finishRun(waiting, SoarNodeRun.STATUS_TIMED_OUT, null, msg);
            return handleFailure(exec, g, rt, ctx, node, waiting, msg);
        }
        String target = TemplateRenderer.renderPlain(node.cfgString("target") == null ? "-" : node.cfgString("target"), ctx);
        String reason = node.cfgString("reason") == null || node.cfgString("reason").isBlank()
                ? "流程需人工审批：" + node.name : node.cfgString("reason");
        int timeout = node.timeoutSeconds != null && node.timeoutSeconds > 0
                ? node.timeoutSeconds : props.getApprovalTimeoutSeconds();
        Map<String, Object> input = new LinkedHashMap<>();
        input.put("target", limit(target, 200));
        input.put("reason", limit(reason, 300));
        input.put("timeoutSeconds", timeout);
        SoarNodeRun run = beginRun(exec, node.key, "APPROVAL", node.name, SoarNodeRun.STATUS_WAITING_APPROVAL, toJson(input));
        createApproval(exec, node, run, limit(target, 255), node.name, limit(reason, 500), "NORMAL", timeout);
        exec.setStatus(SoarExecution.STATUS_WAITING_APPROVAL);
        persist(exec, rt, ctx);
        return StepOutcome.STOP;
    }

    // ==================== 节点：等待 ====================

    private StepOutcome doWait(SoarExecution exec, PlaybookGraph g, RuntimeState rt, Map<String, Object> ctx,
                               PlaybookGraph.Node node) {
        SoarNodeRun waiting = nodeRunMapper.selectLatest(exec.getId(), node.key);
        if (waiting != null && SoarNodeRun.STATUS_WAITING.equals(waiting.getStatus())) {
            if (waiting.getResumeAt() == null || !waiting.getResumeAt().isAfter(LocalDateTime.now())) {
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("resumed", true);
                finishRun(waiting, SoarNodeRun.STATUS_SUCCEEDED, toJson(out), null);
                rt.cursor = node.next;
                exec.setStatus(SoarExecution.STATUS_RUNNING);
                executionMapper.clearResumeAt(exec.getId());
                persist(exec, rt, ctx);
                return StepOutcome.CONTINUE;
            }
            exec.setStatus(SoarExecution.STATUS_WAITING);
            exec.setResumeAt(waiting.getResumeAt());
            persist(exec, rt, ctx);
            return StepOutcome.STOP;
        }
        Integer cfgSec = node.cfgInt("seconds");
        int seconds = cfgSec == null ? 1 : Math.max(1, Math.min(props.getWaitMaxSeconds(), cfgSec));
        LocalDateTime due = LocalDateTime.now().plusSeconds(seconds);
        Map<String, Object> input = new LinkedHashMap<>();
        input.put("seconds", seconds);
        input.put("resumeAt", due.toString());
        SoarNodeRun run = beginRun(exec, node.key, "WAIT", node.name, SoarNodeRun.STATUS_WAITING, toJson(input));
        run.setResumeAt(due);
        nodeRunMapper.updateById(run);
        exec.setStatus(SoarExecution.STATUS_WAITING);
        exec.setResumeAt(due);
        persist(exec, rt, ctx);
        return StepOutcome.STOP;
    }

    // ==================== 节点：并行 ====================

    private StepOutcome doParallel(SoarExecution exec, PlaybookGraph g, RuntimeState rt, Map<String, Object> ctx,
                                   PlaybookGraph.Node node) {
        List<String> starts = node.cfgStringList("branches");
        Map<String, Object> input = new LinkedHashMap<>();
        input.put("branches", starts);
        SoarNodeRun run = beginRun(exec, node.key, "PARALLEL", node.name, SoarNodeRun.STATUS_RUNNING, toJson(input));
        int timeout = node.timeoutSeconds == null || node.timeoutSeconds <= 0
                ? DEFAULT_PARALLEL_TIMEOUT_SECONDS : node.timeoutSeconds;
        int threads = Math.max(1, Math.min(Math.max(1, props.getParallelThreads()), Math.max(1, starts.size())));
        ExecutorService pool = Executors.newFixedThreadPool(threads, r -> {
            Thread t = new Thread(r, "soar-parallel");
            t.setDaemon(true);
            return t;
        });
        boolean dry = dryRun(exec);
        List<Future<BranchOutcome>> futures = new ArrayList<>();
        List<String> branchStarts = new ArrayList<>();
        try {
            for (String s : starts) {
                Map<String, Object> snapshot = new LinkedHashMap<>(ctx);
                branchStarts.add(s);
                futures.add(pool.submit(() -> runBranch(exec, g, s, node.next, snapshot, dry)));
            }
            List<BranchOutcome> outcomes = new ArrayList<>();
            boolean timedOut = false;
            long deadlineMs = System.currentTimeMillis() + timeout * 1000L;
            long remain = timeout * 1000L;
            for (int i = 0; i < futures.size(); i++) {
                Future<BranchOutcome> f = futures.get(i);
                try {
                    outcomes.add(f.get(Math.max(1, remain), TimeUnit.MILLISECONDS));
                } catch (TimeoutException te) {
                    timedOut = true;
                } catch (ExecutionException ee) {
                    Throwable cause = ee.getCause() == null ? ee : ee.getCause();
                    outcomes.add(new BranchOutcome(branchStarts.get(i), false, "分支异常: " + cause.getMessage(), Map.of()));
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    timedOut = true;
                }
                remain = deadlineMs - System.currentTimeMillis();
                if (remain <= 0 && i < futures.size() - 1) {
                    timedOut = true;
                }
                if (timedOut) {
                    break;
                }
            }
            if (timedOut) {
                for (Future<BranchOutcome> f : futures) {
                    f.cancel(true);
                }
                pool.shutdownNow();
                String msg = "并行分支执行超时（" + timeout + " 秒）";
                Map<String, Object> out = new LinkedHashMap<>();
                for (BranchOutcome o : outcomes) {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("start", o.start());
                    m.put("success", o.success());
                    m.put("summary", o.summary());
                    out.put(o.start(), m);
                }
                finishRun(run, SoarNodeRun.STATUS_TIMED_OUT, toJson(out), msg);
                return handleFailure(exec, g, rt, ctx, node, run, msg);
            }
            List<String> failures = new ArrayList<>();
            Map<String, Object> out = new LinkedHashMap<>();
            Map<String, Object> merged = new LinkedHashMap<>();
            for (BranchOutcome o : outcomes) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("success", o.success());
                m.put("summary", limit(o.summary(), 300));
                out.put(o.start(), m);
                if (!o.success()) {
                    failures.add(o.start() + ": " + o.summary());
                } else if (o.delta() != null) {
                    merged.putAll(o.delta());
                }
            }
            if (!failures.isEmpty()) {
                String msg = "并行分支失败: " + String.join("; ", failures);
                finishRun(run, SoarNodeRun.STATUS_FAILED, toJson(out), msg);
                return handleFailure(exec, g, rt, ctx, node, run, msg);
            }
            ctx.putAll(merged);
            finishRun(run, SoarNodeRun.STATUS_SUCCEEDED, toJson(out), null);
            rt.cursor = node.next;
            persist(exec, rt, ctx);
            return StepOutcome.CONTINUE;
        } finally {
            pool.shutdownNow();
        }
    }

    /** 在并行分支线程内顺序执行一个分支链路（仅 ACTION / CONDITION，校验器已保证）；返回相对初始上下文的新增/变更键 */
    private BranchOutcome runBranch(SoarExecution exec, PlaybookGraph g, String startKey, String joinKey,
                                    Map<String, Object> ctx, boolean dry) {
        Map<String, Object> initial = new LinkedHashMap<>(ctx);
        String cursor = startKey;
        int guard = 0;
        while (cursor != null && !cursor.equals(joinKey) && guard++ < PlaybookGraph.MAX_NODES) {
            PlaybookGraph.Node n = g.node(cursor);
            if (n == null) {
                return new BranchOutcome(startKey, false, "节点不存在: " + cursor, Map.of());
            }
            try {
                if ("CONDITION".equals(n.type)) {
                    List<String> exprs = new ArrayList<>();
                    for (PlaybookGraph.Branch b : n.branches) {
                        exprs.add(b.expr);
                    }
                    Map<String, Object> in = new LinkedHashMap<>();
                    in.put("branches", exprs);
                    SoarNodeRun run = beginRun(exec, n.key, "CONDITION", n.name, SoarNodeRun.STATUS_RUNNING, toJson(in));
                    String matched = null;
                    String chosen = n.next;
                    for (PlaybookGraph.Branch b : n.branches) {
                        if (ConditionEvaluator.evaluate(b.expr, ctx)) {
                            matched = b.expr;
                            chosen = b.next;
                            break;
                        }
                    }
                    Map<String, Object> out = new LinkedHashMap<>();
                    out.put("matched", matched == null ? "default" : matched);
                    out.put("next", chosen == null ? "" : chosen);
                    finishRun(run, SoarNodeRun.STATUS_SUCCEEDED, toJson(out), null);
                    cursor = chosen;
                    continue;
                }
                if ("ACTION".equals(n.type)) {
                    ActionDef def;
                    try {
                        def = ActionDef.resolve(n.config, this::loadAction);
                    } catch (IllegalArgumentException e) {
                        SoarNodeRun bad = beginRun(exec, n.key, "ACTION", n.name, SoarNodeRun.STATUS_RUNNING, null);
                        finishRun(bad, SoarNodeRun.STATUS_FAILED, null, e.getMessage());
                        return new BranchOutcome(startKey, false, e.getMessage(), Map.of());
                    }
                    SoarNodeRun run = beginRun(exec, n.key, "ACTION",
                            limit(n.name + "（" + def.name + "）", 128), SoarNodeRun.STATUS_RUNNING, actionInput(def, n, ctx));
                    SoarActionAdapter adapter = registry.get(def.actionType);
                    ActionResult res;
                    if (adapter == null) {
                        res = ActionResult.fail("不支持的动作类型: " + def.actionType);
                    } else {
                        try {
                            res = adapter.execute(def, new ActionContext(ctx, dry, exec.getId(), n.key, exec.getOperator()));
                        } catch (Exception e) {
                            res = ActionResult.fail("动作执行异常: " + e.getMessage());
                        }
                    }
                    Map<String, Object> out = new LinkedHashMap<>();
                    out.put("summary", res == null ? "动作未执行" : res.summary());
                    if (res != null && res.requestPayload() != null) {
                        out.put("request", limit(res.requestPayload(), 2000));
                    }
                    if (res != null && res.responsePayload() != null) {
                        out.put("response", limit(res.responsePayload(), 2000));
                    }
                    if (res != null && res.success()) {
                        if (res.outputs() != null && !res.outputs().isEmpty()) {
                            out.put("outputs", res.outputs());
                            ctx.putAll(res.outputs());
                        }
                        finishRun(run, SoarNodeRun.STATUS_SUCCEEDED, toJson(out), null);
                        cursor = n.next;
                        continue;
                    }
                    String err = res == null ? "动作未执行" : res.summary();
                    finishRun(run, SoarNodeRun.STATUS_FAILED, toJson(out), err);
                    if (n.nextOnFailure != null) {
                        cursor = n.nextOnFailure;
                        continue;
                    }
                    return new BranchOutcome(startKey, false, err, Map.of());
                }
                return new BranchOutcome(startKey, false, "并行分支内不支持节点类型: " + n.type, Map.of());
            } catch (Exception e) {
                return new BranchOutcome(startKey, false, "分支执行异常: " + e.getMessage(), Map.of());
            }
        }
        Map<String, Object> delta = new LinkedHashMap<>();
        for (Map.Entry<String, Object> e : ctx.entrySet()) {
            if (!initial.containsKey(e.getKey()) || !Objects.equals(initial.get(e.getKey()), e.getValue())) {
                if (!"executionId".equals(e.getKey()) && !"dryRun".equals(e.getKey())) {
                    delta.put(e.getKey(), e.getValue());
                }
            }
        }
        return new BranchOutcome(startKey, true, "分支完成", delta);
    }

    // ==================== 节点：子流程 ====================

    private StepOutcome doSub(SoarExecution exec, PlaybookGraph g, RuntimeState rt, Map<String, Object> ctx,
                              PlaybookGraph.Node node) {
        String code = node.cfgString("playbookCode");
        SoarPlaybook childPb = code == null ? null : playbookMapper.selectByCode(code.trim());
        if (childPb == null || (childPb.getEnabled() != null && childPb.getEnabled() != 1)) {
            String msg = "子流程不存在或未启用: " + code;
            SoarNodeRun run = beginRun(exec, node.key, "SUBPLAYBOOK", node.name, SoarNodeRun.STATUS_RUNNING, null);
            finishRun(run, SoarNodeRun.STATUS_FAILED, null, msg);
            return handleFailure(exec, g, rt, ctx, node, run, msg);
        }
        if (Objects.equals(childPb.getId(), exec.getPlaybookId())) {
            String msg = "子流程不能调用剧本自身";
            SoarNodeRun run = beginRun(exec, node.key, "SUBPLAYBOOK", node.name, SoarNodeRun.STATUS_RUNNING, null);
            finishRun(run, SoarNodeRun.STATUS_FAILED, null, msg);
            return handleFailure(exec, g, rt, ctx, node, run, msg);
        }
        int depth = exec.getDepth() == null ? 0 : exec.getDepth();
        if (depth + 1 > props.getMaxDepth()) {
            String msg = "子流程嵌套超过上限 " + props.getMaxDepth() + " 层";
            SoarNodeRun run = beginRun(exec, node.key, "SUBPLAYBOOK", node.name, SoarNodeRun.STATUS_RUNNING, null);
            finishRun(run, SoarNodeRun.STATUS_FAILED, null, msg);
            return handleFailure(exec, g, rt, ctx, node, run, msg);
        }
        PlaybookGraph childGraph;
        try {
            childGraph = PlaybookGraph.parse(childPb.getGraphJson());
        } catch (IllegalArgumentException e) {
            String msg = "子流程定义非法: " + e.getMessage();
            SoarNodeRun run = beginRun(exec, node.key, "SUBPLAYBOOK", node.name, SoarNodeRun.STATUS_RUNNING, null);
            finishRun(run, SoarNodeRun.STATUS_FAILED, null, msg);
            return handleFailure(exec, g, rt, ctx, node, run, msg);
        }
        boolean dry = dryRun(exec);
        SoarExecution child = createExecution(childPb, null, TRIGGER_SUBPB, dry, exec.getOperator(),
                exec.getId(), node.key, depth + 1);
        // 子执行继承父上下文（不含 executionId/dryRun/playbook 变量），告警信息完整传递
        Map<String, Object> childCtx = new LinkedHashMap<>(ctx);
        childCtx.put("playbookCode", childPb.getPlaybookCode());
        childCtx.put("playbookName", childPb.getName());
        childCtx.put("executionId", child.getId());
        childCtx.put("dryRun", dry);
        childCtx.put("parentExecutionId", exec.getId());
        child.setContextJson(toJson(childCtx));
        if (exec.getDeadline() != null && (child.getDeadline() == null || child.getDeadline().isAfter(exec.getDeadline()))) {
            child.setDeadline(exec.getDeadline());
        }
        SoarExecution patch = new SoarExecution();
        patch.setId(child.getId());
        patch.setContextJson(child.getContextJson());
        patch.setDeadline(child.getDeadline());
        executionMapper.updateById(patch);

        Map<String, Object> input = new LinkedHashMap<>();
        input.put("playbookCode", childPb.getPlaybookCode());
        input.put("childExecutionId", child.getId());
        SoarNodeRun run = beginRun(exec, node.key, "SUBPLAYBOOK", node.name, SoarNodeRun.STATUS_WAITING, toJson(input));
        rt.sub = new RuntimeState.Sub(node.key, child.getId());
        exec.setStatus(SoarExecution.STATUS_WAITING);
        persist(exec, rt, ctx);

        advance(child.getId());
        // 返回 CONTINUE：循环顶部 resolveSub 判断子流程是否已完成
        return StepOutcome.CONTINUE;
    }

    /** 处理等待中的子流程（true=继续推进父执行，false=暂停或已终止） */
    private boolean resolveSub(SoarExecution exec, PlaybookGraph g, RuntimeState rt, Map<String, Object> ctx) {
        RuntimeState.Sub sub = rt.sub;
        SoarExecution child = executionMapper.selectById(sub.childExecutionId);
        SoarNodeRun run = nodeRunMapper.selectLatest(exec.getId(), sub.node);
        PlaybookGraph.Node node = g.node(sub.node);
        if (child == null) {
            rt.sub = null;
            if (run != null) {
                finishRun(run, SoarNodeRun.STATUS_FAILED, null, "子流程执行记录不存在");
            }
            return handleFailure(exec, g, rt, ctx, node, run, "子流程执行记录不存在") == StepOutcome.CONTINUE;
        }
        if (!isTerminal(child.getStatus())) {
            if (!SoarExecution.STATUS_WAITING.equals(exec.getStatus())) {
                exec.setStatus(SoarExecution.STATUS_WAITING);
                persist(exec, rt, ctx);
            }
            return false;
        }
        rt.sub = null;
        if (SoarExecution.STATUS_SUCCEEDED.equals(child.getStatus())) {
            if (run != null) {
                Map<String, Object> out = new LinkedHashMap<>();
                out.put("childExecutionId", child.getId());
                out.put("childStatus", child.getStatus());
                finishRun(run, SoarNodeRun.STATUS_SUCCEEDED, toJson(out), null);
            }
            // 合入子流程产出（如 ticketNo / notificationId），不覆盖父剧本标识与执行标识
            Map<String, Object> childCtx = safeContext(child);
            for (Map.Entry<String, Object> e : childCtx.entrySet()) {
                String k = e.getKey();
                if ("playbookCode".equals(k) || "playbookName".equals(k) || "executionId".equals(k)
                        || "dryRun".equals(k) || "parentExecutionId".equals(k)) {
                    continue;
                }
                if (!Objects.equals(ctx.get(k), e.getValue())) {
                    ctx.put(k, e.getValue());
                }
            }
            rt.cursor = node == null ? null : node.next;
            exec.setStatus(SoarExecution.STATUS_RUNNING);
            persist(exec, rt, ctx);
            return true;
        }
        String err = "子流程" + child.getStatus()
                + (child.getErrorMsg() == null || child.getErrorMsg().isBlank() ? "" : "：" + child.getErrorMsg());
        if (run != null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("childExecutionId", child.getId());
            out.put("childStatus", child.getStatus());
            finishRun(run, SoarNodeRun.STATUS_FAILED, toJson(out), err);
        }
        return handleFailure(exec, g, rt, ctx, node, run, err) == StepOutcome.CONTINUE;
    }

    // ==================== 失败处理 / 补偿 / 终态 ====================

    /** 节点失败后的统一处理：先执行节点补偿（如有），再走失败分支，否则执行失败并回滚已完成节点的补偿 */
    private StepOutcome handleFailure(SoarExecution exec, PlaybookGraph g, RuntimeState rt, Map<String, Object> ctx,
                                      PlaybookGraph.Node node, SoarNodeRun run, String reason) {
        if (node != null && node.hasCompensate()) {
            runCompensate(exec, ctx, node, node.compensate);
            if (!rt.compensated.contains(node.key)) {
                rt.compensated.add(node.key);
            }
        }
        if (node != null && node.nextOnFailure != null) {
            rt.cursor = node.nextOnFailure;
            exec.setStatus(SoarExecution.STATUS_RUNNING);
            persist(exec, rt, ctx);
            return StepOutcome.CONTINUE;
        }
        failExecution(exec, g, rt, ctx, reason);
        return StepOutcome.STOP;
    }

    private void finishSuccess(SoarExecution exec, RuntimeState rt, Map<String, Object> ctx) {
        LocalDateTime now = LocalDateTime.now();
        exec.setStatus(SoarExecution.STATUS_SUCCEEDED);
        exec.setFinishedAt(now);
        if (exec.getStartedAt() != null) {
            exec.setDurationMs(Duration.between(exec.getStartedAt(), now).toMillis());
        }
        exec.setRuntimeJson(toJson(rt));
        exec.setContextJson(toJson(ctx));
        executionMapper.updateById(exec);
        executionMapper.clearResumeAt(exec.getId());
    }

    private void failExecution(SoarExecution exec, PlaybookGraph g, RuntimeState rt, Map<String, Object> ctx, String reason) {
        StringBuilder note = new StringBuilder();
        if (rt != null && g != null) {
            List<String> stack = new ArrayList<>(rt.compensateStack);
            for (int i = stack.size() - 1; i >= 0; i--) {
                String key = stack.get(i);
                if (rt.compensated.contains(key)) {
                    continue;
                }
                PlaybookGraph.Node n = g.node(key);
                if (n == null || !n.hasCompensate()) {
                    continue;
                }
                boolean ok = runCompensate(exec, ctx, n, n.compensate);
                if (!rt.compensated.contains(key)) {
                    rt.compensated.add(key);
                }
                if (!ok) {
                    note.append("；回滚补偿失败: ").append(key);
                }
            }
        }
        LocalDateTime now = LocalDateTime.now();
        exec.setStatus(SoarExecution.STATUS_FAILED);
        String msg = (reason == null || reason.isBlank() ? "执行失败" : reason) + note;
        exec.setErrorMsg(limit(msg, 500));
        exec.setFinishedAt(now);
        if (exec.getStartedAt() != null) {
            exec.setDurationMs(Duration.between(exec.getStartedAt(), now).toMillis());
        }
        if (rt != null) {
            exec.setRuntimeJson(toJson(rt));
        }
        if (ctx != null) {
            exec.setContextJson(toJson(ctx));
        }
        executionMapper.updateById(exec);
        executionMapper.clearResumeAt(exec.getId());
    }

    /** 记录损坏等极端场景：直接置失败 */
    private void failExecutionRaw(SoarExecution exec, String reason) {
        LocalDateTime now = LocalDateTime.now();
        SoarExecution patch = new SoarExecution();
        patch.setId(exec.getId());
        patch.setStatus(SoarExecution.STATUS_FAILED);
        patch.setErrorMsg(limit(reason, 500));
        patch.setFinishedAt(now);
        if (exec.getStartedAt() != null) {
            patch.setDurationMs(Duration.between(exec.getStartedAt(), now).toMillis());
        }
        executionMapper.updateById(patch);
        executionMapper.clearResumeAt(exec.getId());
    }

    /** 执行单个补偿动作并写入轨迹（节点 key 为 {@code <原节点>#compensate}，类型 COMPENSATE） */
    private boolean runCompensate(SoarExecution exec, Map<String, Object> ctx, PlaybookGraph.Node node,
                                  Map<String, Object> compConfig) {
        long start = System.currentTimeMillis();
        String key = node.key + "#compensate";
        SoarNodeRun run = new SoarNodeRun();
        run.setId(IdGen.nextId());
        run.setExecutionId(exec.getId());
        run.setNodeKey(key);
        run.setNodeType("COMPENSATE");
        run.setNodeName(limit("补偿：" + node.name, 128));
        run.setStatus(SoarNodeRun.STATUS_RUNNING);
        run.setAttempt(1);
        run.setStartedAt(LocalDateTime.now());
        run.setDeleted(0L);
        try {
            ActionDef def = ActionDef.resolve(compConfig, this::loadAction);
            Map<String, Object> input = new LinkedHashMap<>();
            input.put("actionId", def.actionId);
            input.put("actionType", def.actionType);
            input.put("name", def.name);
            run.setInputJson(toJson(input));
            nodeRunMapper.insert(run);
            SoarActionAdapter adapter = registry.get(def.actionType);
            ActionResult res;
            if (adapter == null) {
                res = ActionResult.fail("不支持的动作类型: " + def.actionType);
            } else {
                try {
                    res = adapter.execute(def, new ActionContext(ctx, dryRun(exec), exec.getId(), key, exec.getOperator()));
                } catch (Exception e) {
                    res = ActionResult.fail("补偿动作执行异常: " + e.getMessage());
                }
            }
            Map<String, Object> output = new LinkedHashMap<>();
            output.put("summary", res.summary());
            if (res.requestPayload() != null) {
                output.put("request", limit(res.requestPayload(), 2000));
            }
            if (res.responsePayload() != null) {
                output.put("response", limit(res.responsePayload(), 2000));
            }
            if (res.outputs() != null && !res.outputs().isEmpty()) {
                output.put("outputs", res.outputs());
            }
            run.setDurationMs((int) Math.min(Integer.MAX_VALUE, System.currentTimeMillis() - start));
            run.setFinishedAt(LocalDateTime.now());
            run.setOutputJson(toJson(output));
            if (res.success()) {
                run.setStatus(SoarNodeRun.STATUS_SUCCEEDED);
                if (res.outputs() != null && !res.outputs().isEmpty()) {
                    ctx.putAll(res.outputs());
                }
            } else {
                run.setStatus(SoarNodeRun.STATUS_FAILED);
                run.setErrorMsg(limit(res.summary(), 500));
            }
            nodeRunMapper.updateById(run);
            return res.success();
        } catch (Exception e) {
            run.setStatus(SoarNodeRun.STATUS_FAILED);
            run.setErrorMsg(limit("补偿动作配置非法: " + e.getMessage(), 500));
            run.setDurationMs((int) Math.min(Integer.MAX_VALUE, System.currentTimeMillis() - start));
            run.setFinishedAt(LocalDateTime.now());
            if (run.getInputJson() == null) {
                nodeRunMapper.insert(run);
            } else {
                nodeRunMapper.updateById(run);
            }
            return false;
        }
    }

    /** 执行级超时：挂起节点标 TIMED_OUT、待审批作废、触发回滚补偿后置 FAILED */
    private void timeoutExecution(SoarExecution exec) {
        RuntimeState rt = safeRuntime(exec);
        PlaybookGraph g = safeGraph(rt);
        Map<String, Object> ctx = safeContext(exec);
        List<SoarNodeRun> runs = nodeRunMapper.listByExecution(exec.getId(), 500);
        if (runs != null) {
            for (SoarNodeRun r : runs) {
                if (r == null) {
                    continue;
                }
                if (SoarNodeRun.STATUS_RUNNING.equals(r.getStatus()) || SoarNodeRun.STATUS_WAITING.equals(r.getStatus())
                        || SoarNodeRun.STATUS_WAITING_APPROVAL.equals(r.getStatus())) {
                    finishRun(r, SoarNodeRun.STATUS_TIMED_OUT, null, "执行超时");
                }
            }
        }
        closePendingApprovals(exec.getId(), SoarApproval.STATUS_EXPIRED, "执行超时自动作废");
        if (rt != null) {
            rt.sub = null;
        }
        failExecution(exec, g, rt, ctx, "执行超时（截止 " + exec.getDeadline() + "）");
    }

    // ==================== 审批 ====================

    private void createApproval(SoarExecution exec, PlaybookGraph.Node node, SoarNodeRun run, String target,
                                String actionName, String reason, String riskLevel, int timeoutSeconds) {
        LocalDateTime now = LocalDateTime.now();
        SoarApproval ap = new SoarApproval();
        ap.setId(IdGen.nextId());
        ap.setExecutionId(exec.getId());
        ap.setNodeRunId(run == null ? null : run.getId());
        ap.setNodeKey(node.key);
        ap.setPlaybookCode(exec.getPlaybookCode());
        ap.setActionName(limit(actionName, 128));
        ap.setTarget(limit(target, 255));
        ap.setReason(limit(reason, 500));
        ap.setRiskLevel(riskLevel);
        ap.setStatus(SoarApproval.STATUS_PENDING);
        ap.setRequestedBy(exec.getOperator());
        ap.setExpireTime(now.plusSeconds(Math.max(1, timeoutSeconds)));
        ap.setDeleted(0L);
        approvalMapper.insert(ap);
    }

    /**
     * 人工审批：通过后恢复执行（显式审批节点直接通过；高危动作节点记录审批标记后执行动作）；
     * 驳回或过期按节点失败处理（补偿 / 失败分支 / 回滚）。审批人不得与发起人相同（SYSTEM 自动触发除外）。
     */
    public SoarApproval decide(Long approvalId, boolean approve, String remark, String operator) {
        SoarApproval snapshot = approvalMapper.selectById(approvalId);
        if (snapshot == null) {
            throw new IllegalArgumentException("审批记录不存在");
        }
        ReentrantLock lock = lockOf(snapshot.getExecutionId());
        lock.lock();
        try {
            return decideLocked(approvalId, approve, remark, operator);
        } finally {
            lock.unlock();
        }
    }

    /** 审批决策主体：须持有该执行的分片锁；以 DB 条件更新（status='PENDING'）做 CAS，失败即中止 */
    private SoarApproval decideLocked(Long approvalId, boolean approve, String remark, String operator) {
        SoarApproval ap = approvalMapper.selectById(approvalId);
        if (ap == null) {
            throw new IllegalArgumentException("审批记录不存在");
        }
        if (!SoarApproval.STATUS_PENDING.equals(ap.getStatus())) {
            throw new IllegalArgumentException("审批已处理，当前状态: " + ap.getStatus());
        }
        LocalDateTime now = LocalDateTime.now();
        if (ap.getExpireTime() != null && ap.getExpireTime().isBefore(now)) {
            expireApproval(ap);
            return approvalMapper.selectById(approvalId);
        }
        SoarExecution exec = executionMapper.selectById(ap.getExecutionId());
        if (exec == null || isTerminal(exec.getStatus())) {
            throw new IllegalArgumentException("执行已结束，无法审批");
        }
        if (exec.getOperator() != null && !OPERATOR_SYSTEM.equals(exec.getOperator())
                && exec.getOperator().equals(operator)) {
            throw new IllegalArgumentException("审批人不能与发起人相同（职责分离）");
        }
        RuntimeState rt = safeRuntime(exec);
        PlaybookGraph g = safeGraph(rt);
        Map<String, Object> ctx = safeContext(exec);
        PlaybookGraph.Node node = g == null ? null : g.node(ap.getNodeKey());
        if (rt == null || g == null || node == null) {
            throw new IllegalArgumentException("执行上下文缺失，无法恢复");
        }
        // V3 双人复核：同一审批人不得对同一高危节点重复投票（防止一人占两张票绕过复核）
        if (approve && !"APPROVAL".equals(node.type) && rt.approvers != null) {
            List<String> voted = rt.approvers.get(node.key);
            if (voted != null && voted.contains(operator)) {
                throw new IllegalArgumentException("同一审批人不能重复审批同一节点（双人复核需不同审批人）");
            }
        }
        SoarNodeRun run = ap.getNodeRunId() == null ? null : nodeRunMapper.selectById(ap.getNodeRunId());
        SoarApproval patch = new SoarApproval();
        patch.setId(ap.getId());
        patch.setStatus(approve ? SoarApproval.STATUS_APPROVED : SoarApproval.STATUS_REJECTED);
        patch.setDecidedBy(operator);
        patch.setDecideRemark(limit(remark == null ? "" : remark, 500));
        patch.setDecideTime(now);
        if (approve) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("approvedBy", operator);
            out.put("remark", remark == null ? "" : limit(remark, 300));
            final boolean approvalNode = "APPROVAL".equals(node.type);
            final boolean[] partialVote = {false};
            // B4：审批 CAS + 节点轨迹 + 关闭同执行其余审批单 + 执行状态/游标 同一事务提交；
            // B1：CAS 影响 0 行说明已被并发处理，抛错中止（事务回滚，不推进也不回滚执行）。
            // 动作执行（advanceInternal）放在事务提交后、执行锁内进行，外呼不纳入数据库事务。
            inTx(() -> {
                if (approvalMapper.updateById(patch) == 0) {
                    throw new IllegalArgumentException("审批已被处理，请刷新后查看最新状态");
                }
                if (approvalNode) {
                    if (run != null) {
                        finishRun(run, SoarNodeRun.STATUS_SUCCEEDED, toJson(out), null);
                    }
                    rt.cursor = node.next;
                    closePendingApprovals(exec.getId(), SoarApproval.STATUS_CANCELLED, "审批已通过，关闭同执行其余待审批");
                } else {
                    // V3 双人复核：高危动作需 audit.soar.high-risk-required-approvals 名不同审批人通过
                    int required = Math.max(1, props.getHighRiskRequiredApprovals());
                    if (rt.approvers == null) {
                        rt.approvers = new LinkedHashMap<>();
                    }
                    List<String> approvers = rt.approvers.computeIfAbsent(node.key, k -> new ArrayList<>());
                    if (!approvers.contains(operator)) {
                        approvers.add(operator);
                    }
                    if (approvers.size() < required) {
                        // 复核未满：记录本票并保持等待，不推进执行
                        exec.setStatus(SoarExecution.STATUS_WAITING_APPROVAL);
                        persist(exec, rt, ctx);
                        partialVote[0] = true;
                        return;
                    }
                    if (!rt.approved.contains(node.key)) {
                        rt.approved.add(node.key);
                    }
                    // 关闭同执行其余待审批单，避免被过期扫描误判为超时失败
                    closePendingApprovals(exec.getId(), SoarApproval.STATUS_CANCELLED, "已满足审批人数，关闭同执行其余待审批");
                }
                exec.setStatus(SoarExecution.STATUS_RUNNING);
                persist(exec, rt, ctx);
            });
            if (partialVote[0]) {
                return approvalMapper.selectById(approvalId);
            }
            advanceInternal(exec.getId());
            afterAdvance(exec.getId());
        } else {
            String reason = "审批被拒绝" + (remark == null || remark.isBlank() ? "" : "：" + remark);
            // B4：审批 CAS + 关闭同执行其余待审批单 + 节点轨迹 同事务；补偿/失败分支可能外呼，提交后再执行
            inTx(() -> {
                if (approvalMapper.updateById(patch) == 0) {
                    throw new IllegalArgumentException("审批已被处理，请刷新后查看最新状态");
                }
                closePendingApprovals(exec.getId(), SoarApproval.STATUS_CANCELLED, "审批被驳回，关闭同执行其余待审批");
                if (run != null) {
                    Map<String, Object> out = new LinkedHashMap<>();
                    out.put("rejectedBy", operator);
                    out.put("remark", remark == null ? "" : limit(remark, 300));
                    finishRun(run, SoarNodeRun.STATUS_REJECTED, toJson(out), reason);
                }
            });
            exec.setStatus(SoarExecution.STATUS_RUNNING);
            StepOutcome outcome = handleFailure(exec, g, rt, ctx, node, run, reason);
            if (outcome == StepOutcome.CONTINUE) {
                advanceInternal(exec.getId());
            }
            afterAdvance(exec.getId());
        }
        return approvalMapper.selectById(approvalId);
    }

    /** 审批过期：标 EXPIRED，节点 TIMED_OUT，走失败分支/补偿/回滚 */
    private void expireApproval(SoarApproval ap) {
        SoarApproval patch = new SoarApproval();
        patch.setId(ap.getId());
        patch.setStatus(SoarApproval.STATUS_EXPIRED);
        patch.setDecidedBy(OPERATOR_SYSTEM);
        patch.setDecideRemark("审批超时自动过期");
        patch.setDecideTime(LocalDateTime.now());
        // CAS：仅当仍为 PENDING 时过期生效；已被人工处理（0 行）则不重复回滚失败
        if (approvalMapper.updateById(patch) == 0) {
            return;
        }
        SoarExecution exec = executionMapper.selectById(ap.getExecutionId());
        if (exec == null || isTerminal(exec.getStatus())) {
            return;
        }
        RuntimeState rt = safeRuntime(exec);
        PlaybookGraph g = safeGraph(rt);
        Map<String, Object> ctx = safeContext(exec);
        if (g == null || rt == null) {
            failExecutionRaw(exec, "审批过期且执行上下文缺失");
            return;
        }
        SoarNodeRun run = ap.getNodeRunId() == null ? null : nodeRunMapper.selectById(ap.getNodeRunId());
        if (run != null) {
            finishRun(run, SoarNodeRun.STATUS_TIMED_OUT, null, "审批超时（截止 " + ap.getExpireTime() + "）");
        }
        PlaybookGraph.Node node = g.node(ap.getNodeKey());
        exec.setStatus(SoarExecution.STATUS_RUNNING);
        StepOutcome outcome = handleFailure(exec, g, rt, ctx, node, run, "审批超时未处理");
        if (outcome == StepOutcome.CONTINUE) {
            advance(exec.getId());
        }
        afterAdvance(exec.getId());
    }

    private void closePendingApprovals(Long executionId, String status, String remark) {
        try {
            List<SoarApproval> list = approvalMapper.page(null, executionId, 0, 200, null);
            if (list == null) {
                return;
            }
            for (SoarApproval a : list) {
                if (a != null && SoarApproval.STATUS_PENDING.equals(a.getStatus())) {
                    SoarApproval patch = new SoarApproval();
                    patch.setId(a.getId());
                    patch.setStatus(status);
                    patch.setDecidedBy(OPERATOR_SYSTEM);
                    patch.setDecideRemark(remark);
                    patch.setDecideTime(LocalDateTime.now());
                    approvalMapper.updateById(patch);
                }
            }
        } catch (Exception e) {
            log.debug("关闭待审批记录失败: {}", e.getMessage());
        }
    }

    /** 取消执行（人工停止）：挂起节点与待审批作废，不触发补偿 */
    public SoarExecution cancel(Long executionId, String operator) {
        if (executionId == null) {
            throw new IllegalArgumentException("执行不存在");
        }
        ReentrantLock lock = lockOf(executionId);
        lock.lock();
        try {
            SoarExecution exec = executionMapper.selectById(executionId);
            if (exec == null) {
                throw new IllegalArgumentException("执行不存在");
            }
            if (isTerminal(exec.getStatus())) {
                throw new IllegalArgumentException("执行已结束，无法取消");
            }
            List<SoarNodeRun> runs = nodeRunMapper.listByExecution(executionId, 500);
            if (runs != null) {
                for (SoarNodeRun r : runs) {
                    if (r == null) {
                        continue;
                    }
                    if (SoarNodeRun.STATUS_RUNNING.equals(r.getStatus()) || SoarNodeRun.STATUS_WAITING.equals(r.getStatus())
                            || SoarNodeRun.STATUS_WAITING_APPROVAL.equals(r.getStatus())) {
                        finishRun(r, SoarNodeRun.STATUS_CANCELLED, null, "执行已取消");
                    }
                }
            }
            closePendingApprovals(executionId, SoarApproval.STATUS_CANCELLED, "执行已取消");
            LocalDateTime now = LocalDateTime.now();
            exec.setStatus(SoarExecution.STATUS_CANCELLED);
            exec.setErrorMsg(limit("人工取消：" + operator, 500));
            exec.setFinishedAt(now);
            if (exec.getStartedAt() != null) {
                exec.setDurationMs(Duration.between(exec.getStartedAt(), now).toMillis());
            }
            executionMapper.updateById(exec);
            executionMapper.clearResumeAt(executionId);
            afterAdvance(executionId);
            return executionMapper.selectById(executionId);
        } finally {
            lock.unlock();
        }
    }

    /** 子流程结束后通知父执行继续推进（逐级向上） */
    private void afterAdvance(Long executionId) {
        try {
            SoarExecution exec = executionMapper.selectById(executionId);
            if (exec == null || !isTerminal(exec.getStatus()) || exec.getParentExecutionId() == null) {
                return;
            }
            Long parentId = exec.getParentExecutionId();
            SoarExecution parent = executionMapper.selectById(parentId);
            if (parent == null || isTerminal(parent.getStatus())) {
                return;
            }
            advance(parentId);
            afterAdvance(parentId);
        } catch (Exception e) {
            log.warn("子流程结束回调父执行失败 {}: {}", executionId, e.getMessage());
        }
    }

    // ==================== 定时恢复（WAIT 到期 / 审批过期 / 执行超时） ====================

    @Scheduled(fixedDelayString = "${audit.soar.reaper-interval-ms:5000}")
    public void reapScheduled() {
        if (!props.isEnabled() || !com.audit.utils.RoleGuard.isWeb()) {
            return; // 定时恢复仅 web 主进程执行
        }
        try {
            reap();
        } catch (Exception e) {
            log.warn("SOAR 定时恢复异常: {}", e.getMessage());
        }
    }

    /**
     * 单轮恢复扫描（供定时任务与测试直接调用）。
     *
     * <p>跨实例防重（B2）：WAIT 恢复以「条件清空 resume_at」抢占（返回 1 才推进）；
     * 执行超时以「条件置 FAILED」抢占（claimTimeout 返回 1 才做超时回滚）；
     * 审批过期以「条件置 EXPIRED」抢占（updateById 影响 0 行即已被人工处理）。
     * 进程内再叠加执行分片锁，避免与正在进行的 advance/decide/cancel 并发。</p>
     */
    public void reap() {
        LocalDateTime now = LocalDateTime.now();
        List<SoarExecution> waits = executionMapper.selectDueWaits(now, 50);
        if (waits != null) {
            for (SoarExecution exec : waits) {
                if (exec == null) {
                    continue;
                }
                try {
                    // 抢占：resume_at 非空才清空成功（并发 reaper 只有一个赢家）
                    if (executionMapper.clearResumeAt(exec.getId()) == 0) {
                        continue;
                    }
                    advance(exec.getId());
                    afterAdvance(exec.getId());
                } catch (Exception e) {
                    log.warn("WAIT 恢复失败 #{}: {}", exec.getId(), e.getMessage());
                }
            }
        }
        List<SoarExecution> timeouts = executionMapper.selectDueTimeouts(now, 50);
        if (timeouts != null) {
            for (SoarExecution exec : timeouts) {
                if (exec == null) {
                    continue;
                }
                try {
                    ReentrantLock lock = lockOf(exec.getId());
                    lock.lock();
                    try {
                        SoarExecution fresh = executionMapper.selectById(exec.getId());
                        if (fresh != null && !isTerminal(fresh.getStatus()) && claimTimeout(fresh.getId())) {
                            timeoutExecution(fresh);
                            afterAdvance(fresh.getId());
                        }
                    } finally {
                        lock.unlock();
                    }
                } catch (Exception e) {
                    log.warn("执行超时处理失败 #{}: {}", exec.getId(), e.getMessage());
                }
            }
        }
        List<SoarApproval> expired = approvalMapper.selectExpired(now, 50);
        if (expired != null) {
            for (SoarApproval ap : expired) {
                if (ap == null) {
                    continue;
                }
                try {
                    ReentrantLock lock = lockOf(ap.getExecutionId());
                    lock.lock();
                    try {
                        expireApproval(ap);
                    } finally {
                        lock.unlock();
                    }
                } catch (Exception e) {
                    log.warn("审批过期处理失败 #{}: {}", ap.getId(), e.getMessage());
                }
            }
        }
    }

    // ==================== 工具方法 ====================

    private void persist(SoarExecution exec, RuntimeState rt, Map<String, Object> ctx) {
        if (rt != null) {
            exec.setRuntimeJson(toJson(rt));
        }
        if (ctx != null) {
            exec.setContextJson(toJson(ctx));
        }
        executionMapper.updateById(exec);
    }

    private SoarNodeRun beginRun(SoarExecution exec, String key, String type, String name, String status, String inputJson) {
        SoarNodeRun run = new SoarNodeRun();
        run.setId(IdGen.nextId());
        run.setExecutionId(exec.getId());
        run.setNodeKey(key);
        run.setNodeType(type);
        run.setNodeName(limit(name == null ? key : name, 128));
        run.setStatus(status);
        run.setAttempt(1);
        run.setInputJson(limit(inputJson, 6000));
        run.setStartedAt(LocalDateTime.now());
        run.setDeleted(0L);
        nodeRunMapper.insert(run);
        return run;
    }

    private void finishRun(SoarNodeRun run, String status, String outputJson, String errorMsg) {
        LocalDateTime now = LocalDateTime.now();
        run.setStatus(status);
        if (outputJson != null) {
            run.setOutputJson(limit(outputJson, 6000));
        }
        if (errorMsg != null) {
            run.setErrorMsg(limit(errorMsg, 500));
        }
        run.setFinishedAt(now);
        if (run.getStartedAt() != null) {
            run.setDurationMs((int) Math.min(Integer.MAX_VALUE, Duration.between(run.getStartedAt(), now).toMillis()));
        }
        nodeRunMapper.updateById(run);
    }

    private String actionInput(ActionDef def, PlaybookGraph.Node node, Map<String, Object> ctx) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("actionId", def.actionId);
        m.put("actionType", def.actionType);
        m.put("actionName", def.name);
        m.put("riskLevel", def.isHighRisk() ? "HIGH" : def.riskLevel);
        m.put("params", def.params);
        m.put("target", ActionTargets.of(def, ctx));
        return toJson(m);
    }

    private Map<String, Object> buildContext(SoarPlaybook pb, AlertEvent a, String operator, boolean dryRun, Long executionId) {
        Map<String, Object> ctx = new LinkedHashMap<>();
        ctx.put("playbookCode", pb.getPlaybookCode());
        ctx.put("playbookName", pb.getName());
        ctx.put("playbookId", pb.getId());
        ctx.put("executionId", executionId);
        ctx.put("dryRun", dryRun);
        ctx.put("operator", operator);
        ctx.put("now", LocalDateTime.now().toString());
        if (a != null) {
            ctx.put("alertId", a.getId());
            ctx.put("eventId", a.getEventId());
            ctx.put("alertTitle", a.getAlertTitle());
            ctx.put("alertType", a.getAlertType());
            ctx.put("threatLevel", a.getThreatLevel());
            ctx.put("riskScore", a.getRiskScore());
            ctx.put("sourceIp", a.getSourceIp());
            ctx.put("destIp", a.getDestIp());
            ctx.put("userName", a.getUserName());
            ctx.put("assetName", a.getAssetName());
            ctx.put("hostName", a.getAssetName());
            ctx.put("ruleName", a.getRuleName());
            ctx.put("rawMessage", a.getRawMessage());
            ctx.put("eventTime", a.getEventTime() == null ? "" : a.getEventTime().toString());
        }
        return ctx;
    }

    public RuntimeState readRuntime(SoarExecution exec) {
        if (exec.getRuntimeJson() == null || exec.getRuntimeJson().isBlank()) {
            throw new IllegalArgumentException("执行缺少运行态");
        }
        try {
            RuntimeState rt = PlaybookGraph.mapper().readValue(exec.getRuntimeJson(), RuntimeState.class);
            if (rt == null) {
                throw new IllegalArgumentException("运行态为空");
            }
            if (rt.approved == null) {
                rt.approved = new ArrayList<>();
            }
            if (rt.compensateStack == null) {
                rt.compensateStack = new ArrayList<>();
            }
            if (rt.compensated == null) {
                rt.compensated = new ArrayList<>();
            }
            if (rt.approvers == null) {
                rt.approvers = new LinkedHashMap<>();
            }
            return rt;
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("运行态解析失败: " + e.getMessage());
        }
    }

    private RuntimeState safeRuntime(SoarExecution exec) {
        try {
            return readRuntime(exec);
        } catch (Exception e) {
            return null;
        }
    }

    private PlaybookGraph safeGraph(RuntimeState rt) {
        if (rt == null || rt.graphJson == null) {
            return null;
        }
        try {
            return PlaybookGraph.parse(rt.graphJson);
        } catch (Exception e) {
            return null;
        }
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> readContext(SoarExecution exec) {
        if (exec == null || exec.getContextJson() == null || exec.getContextJson().isBlank()) {
            return new LinkedHashMap<>();
        }
        try {
            Map<String, Object> m = PlaybookGraph.mapper().readValue(exec.getContextJson(),
                    new com.fasterxml.jackson.core.type.TypeReference<LinkedHashMap<String, Object>>() {
                    });
            return m == null ? new LinkedHashMap<>() : m;
        } catch (Exception e) {
            return new LinkedHashMap<>();
        }
    }

    private Map<String, Object> safeContext(SoarExecution exec) {
        return readContext(exec);
    }

    private static boolean dryRun(SoarExecution exec) {
        return exec.getDryRun() != null && exec.getDryRun() == 1;
    }

    public static boolean isTerminal(String status) {
        return SoarExecution.STATUS_SUCCEEDED.equals(status) || SoarExecution.STATUS_FAILED.equals(status)
                || SoarExecution.STATUS_CANCELLED.equals(status);
    }

    public static boolean matchAlertType(String configured, String alertType) {
        if (configured == null || configured.isBlank()) {
            return true;
        }
        if (alertType == null) {
            return false;
        }
        for (String t : configured.split("[,，]")) {
            if (t.trim().equalsIgnoreCase(alertType.trim())) {
                return true;
            }
        }
        return false;
    }

    private void submit(Runnable task) {
        try {
            poolManager.getAlertPool().submit(() -> {
                try {
                    task.run();
                } catch (Exception e) {
                    log.warn("SOAR 异步任务异常: {}", e.getMessage());
                }
            });
        } catch (Exception e) {
            log.warn("SOAR 异步任务提交失败: {}", e.getMessage());
        }
    }

    private String toJson(Object o) {
        try {
            return PlaybookGraph.mapper().writeValueAsString(o);
        } catch (Exception e) {
            return "{}";
        }
    }

    private static String limit(String s, int max) {
        if (s == null) {
            return null;
        }
        return s.length() > max ? s.substring(0, max) : s;
    }
}
