package com.audit.soar;

import com.audit.entity.ResponseAction;
import com.audit.entity.SoarPlaybook;
import com.audit.soar.action.ActionDef;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/**
 * 剧本 DAG 保存期校验：结构、引用完整性、环路、并行分支约束、条件表达式编译、动作定义可解析。
 * 校验失败抛 IllegalArgumentException（控制器转 400）。
 */
public final class PlaybookValidator {

    public static final int MAX_RETRY = 5;
    public static final int MAX_RETRY_INTERVAL_SECONDS = 60;
    public static final int MAX_ACTION_TIMEOUT_SECONDS = 300;
    public static final int MAX_APPROVAL_TIMEOUT_SECONDS = 604800;
    public static final int MAX_WAIT_SECONDS = 3600;

    private PlaybookValidator() {
    }

    public static void validate(PlaybookGraph g, Long playbookId,
                                Function<Long, ResponseAction> actions,
                                Function<String, SoarPlaybook> playbooks) {
        if (g.start == null || g.start.isBlank()) {
            throw new IllegalArgumentException("剧本缺少起始节点 start");
        }
        if (!g.nodes.containsKey(g.start)) {
            throw new IllegalArgumentException("起始节点不存在: " + g.start);
        }
        for (PlaybookGraph.Node n : g.nodes.values()) {
            checkRef(g, n, n.next, "next");
            checkRef(g, n, n.nextOnFailure, "nextOnFailure");
        }
        for (PlaybookGraph.Node n : g.nodes.values()) {
            switch (n.type) {
                case "CONDITION" -> validateCondition(g, n);
                case "ACTION" -> validateAction(n, actions);
                case "APPROVAL" -> validateApproval(n);
                case "WAIT" -> validateWait(n);
                case "PARALLEL" -> validateParallel(g, n, actions);
                case "SUBPLAYBOOK" -> validateSub(n, playbookId, playbooks);
                default -> throw new IllegalArgumentException("不支持的节点类型: " + n.type);
            }
        }
        detectCycle(g);
    }

    private static void checkRef(PlaybookGraph g, PlaybookGraph.Node n, String target, String field) {
        if (target != null && !g.nodes.containsKey(target)) {
            throw new IllegalArgumentException("节点 " + n.key + " 的 " + field + " 指向不存在的节点: " + target);
        }
        if (target != null && target.equals(n.key)) {
            throw new IllegalArgumentException("节点 " + n.key + " 的 " + field + " 不能指向自身");
        }
    }

    private static void validateCondition(PlaybookGraph g, PlaybookGraph.Node n) {
        if (n.hasCompensate()) {
            throw new IllegalArgumentException("节点 " + n.key + " 是条件节点，不支持补偿动作");
        }
        int idx = 0;
        for (PlaybookGraph.Branch b : n.branches) {
            idx++;
            if (b.expr == null || b.expr.isBlank()) {
                throw new IllegalArgumentException("节点 " + n.key + " 第 " + idx + " 个分支缺少 expr");
            }
            try {
                ConditionEvaluator.validate(b.expr);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("节点 " + n.key + " 第 " + idx + " 个分支表达式非法：" + e.getMessage());
            }
            if (b.next == null || b.next.isBlank()) {
                throw new IllegalArgumentException("节点 " + n.key + " 第 " + idx + " 个分支缺少 next");
            }
            if (!g.nodes.containsKey(b.next)) {
                throw new IllegalArgumentException("节点 " + n.key + " 第 " + idx + " 个分支指向不存在的节点: " + b.next);
            }
            if (b.next.equals(n.key)) {
                throw new IllegalArgumentException("节点 " + n.key + " 的分支不能指向自身");
            }
        }
    }

    private static void validateAction(PlaybookGraph.Node n, Function<Long, ResponseAction> actions) {
        try {
            ActionDef def = ActionDef.resolve(n.config, actions);
            if (def.url != null && !def.url.isBlank() && !def.url.matches("https?://.*") && !def.url.contains("${")) {
                throw new IllegalArgumentException("url 仅允许 http/https");
            }
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("节点 " + n.key + " 动作配置非法：" + e.getMessage());
        }
        if (n.retryMax != null && (n.retryMax < 0 || n.retryMax > MAX_RETRY)) {
            throw new IllegalArgumentException("节点 " + n.key + " retry.max 必须在 0-" + MAX_RETRY + " 之间");
        }
        if (n.retryIntervalSeconds != null && (n.retryIntervalSeconds < 0 || n.retryIntervalSeconds > MAX_RETRY_INTERVAL_SECONDS)) {
            throw new IllegalArgumentException("节点 " + n.key + " retry.intervalSeconds 必须在 0-" + MAX_RETRY_INTERVAL_SECONDS + " 之间");
        }
        if (n.timeoutSeconds != null && (n.timeoutSeconds < 1 || n.timeoutSeconds > MAX_ACTION_TIMEOUT_SECONDS)) {
            throw new IllegalArgumentException("节点 " + n.key + " timeoutSeconds 必须在 1-" + MAX_ACTION_TIMEOUT_SECONDS + " 之间");
        }
        if (n.hasCompensate()) {
            try {
                ActionDef.resolve(n.compensate, actions);
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("节点 " + n.key + " 补偿动作配置非法：" + e.getMessage());
            }
        }
    }

    private static void validateApproval(PlaybookGraph.Node n) {
        if (n.hasCompensate()) {
            throw new IllegalArgumentException("节点 " + n.key + " 是审批节点，不支持补偿动作");
        }
        if (n.timeoutSeconds != null && (n.timeoutSeconds < 1 || n.timeoutSeconds > MAX_APPROVAL_TIMEOUT_SECONDS)) {
            throw new IllegalArgumentException("节点 " + n.key + " 审批超时必须在 1-" + MAX_APPROVAL_TIMEOUT_SECONDS + " 秒之间");
        }
        if (n.retryMax != null && n.retryMax > 0) {
            throw new IllegalArgumentException("节点 " + n.key + " 是审批节点，不支持重试配置");
        }
    }

    private static void validateWait(PlaybookGraph.Node n) {
        if (n.hasCompensate()) {
            throw new IllegalArgumentException("节点 " + n.key + " 是等待节点，不支持补偿动作");
        }
        Integer sec = n.cfgInt("seconds");
        if (sec == null || sec < 1 || sec > MAX_WAIT_SECONDS) {
            throw new IllegalArgumentException("节点 " + n.key + " 等待节点 config.seconds 必须在 1-" + MAX_WAIT_SECONDS + " 之间");
        }
        if (n.retryMax != null && n.retryMax > 0) {
            throw new IllegalArgumentException("节点 " + n.key + " 是等待节点，不支持重试配置");
        }
    }

    private static void validateSub(PlaybookGraph.Node n, Long playbookId, Function<String, SoarPlaybook> playbooks) {
        if (n.hasCompensate()) {
            throw new IllegalArgumentException("节点 " + n.key + " 是子流程节点，不支持补偿动作（请在子流程内部动作节点配置）");
        }
        String code = n.cfgString("playbookCode");
        if (code == null || code.isBlank()) {
            throw new IllegalArgumentException("节点 " + n.key + " 子流程节点缺少 config.playbookCode");
        }
        SoarPlaybook target = playbooks.apply(code.trim());
        if (target == null) {
            throw new IllegalArgumentException("节点 " + n.key + " 引用的子流程不存在: " + code);
        }
        if (playbookId != null && playbookId.equals(target.getId())) {
            throw new IllegalArgumentException("节点 " + n.key + " 子流程不能引用剧本自身（循环调用）");
        }
        // 间接循环：A→B→A（沿已保存剧本的 SUBPLAYBOOK 引用回溯，能回到当前剧本即拒绝）
        if (playbookId != null && target.getId() != null
                && referencesPlaybook(target, playbookId, playbooks, new HashSet<>())) {
            throw new IllegalArgumentException("节点 " + n.key + " 子流程存在循环引用（间接调用回当前剧本）: " + code.trim());
        }
        if (target.getEnabled() != null && target.getEnabled() != 1) {
            throw new IllegalArgumentException("节点 " + n.key + " 引用的子流程未启用: " + code);
        }
    }

    /** 从 from 出发沿已保存剧本的 SUBPLAYBOOK 引用 DFS，判断是否引用到 targetId */
    private static boolean referencesPlaybook(SoarPlaybook from, Long targetId,
                                              Function<String, SoarPlaybook> playbooks, Set<Long> visited) {
        if (from == null || from.getId() == null || !visited.add(from.getId())) {
            return false;
        }
        if (targetId.equals(from.getId())) {
            return true;
        }
        if (from.getGraphJson() == null || from.getGraphJson().isBlank()) {
            return false;
        }
        PlaybookGraph g;
        try {
            g = PlaybookGraph.parse(from.getGraphJson());
        } catch (Exception e) {
            return false;
        }
        for (PlaybookGraph.Node bn : g.nodes.values()) {
            if (!"SUBPLAYBOOK".equals(bn.type)) {
                continue;
            }
            String childCode = bn.cfgString("playbookCode");
            if (childCode == null || childCode.isBlank()) {
                continue;
            }
            SoarPlaybook next = playbooks.apply(childCode.trim());
            if (next != null && referencesPlaybook(next, targetId, playbooks, visited)) {
                return true;
            }
        }
        return false;
    }

    private static void validateParallel(PlaybookGraph g, PlaybookGraph.Node n, Function<Long, ResponseAction> actions) {
        if (n.hasCompensate()) {
            throw new IllegalArgumentException("节点 " + n.key + " 是并行节点，不支持补偿动作（请在并行分支内动作节点配置）");
        }
        if (n.timeoutSeconds != null && (n.timeoutSeconds < 1 || n.timeoutSeconds > MAX_ACTION_TIMEOUT_SECONDS)) {
            throw new IllegalArgumentException("节点 " + n.key + " timeoutSeconds 必须在 1-" + MAX_ACTION_TIMEOUT_SECONDS + " 之间");
        }
        List<String> branches = n.cfgStringList("branches");
        if (branches.isEmpty()) {
            branches = extractBranchKeys(n);
        }
        if (branches.size() < 2) {
            throw new IllegalArgumentException("节点 " + n.key + " 并行节点至少需要 2 个分支（config.branches 为起始节点 key 列表）");
        }
        if (branches.size() > PlaybookGraph.MAX_BRANCHES) {
            throw new IllegalArgumentException("节点 " + n.key + " 并行分支超过上限 " + PlaybookGraph.MAX_BRANCHES);
        }
        String join = n.next;
        Set<String> used = new HashSet<>();
        for (String start : branches) {
            if (!g.nodes.containsKey(start)) {
                throw new IllegalArgumentException("节点 " + n.key + " 并行分支起始节点不存在: " + start);
            }
            if (start.equals(n.key)) {
                throw new IllegalArgumentException("节点 " + n.key + " 并行分支不能指向自身");
            }
            if (join != null && start.equals(join)) {
                throw new IllegalArgumentException("节点 " + n.key + " 并行分支不能直接指向汇合节点: " + start);
            }
            // BFS 收集分支内部节点（不越过 join）
            Set<String> branchSet = new LinkedHashSet<>();
            Deque<String> queue = new ArrayDeque<>();
            queue.add(start);
            while (!queue.isEmpty()) {
                String cur = queue.poll();
                if (cur == null || cur.equals(join)) {
                    continue;
                }
                if (!branchSet.add(cur)) {
                    continue;
                }
                PlaybookGraph.Node bn = g.nodes.get(cur);
                if (bn == null) {
                    throw new IllegalArgumentException("节点 " + n.key + " 并行分支引用了不存在的节点: " + cur);
                }
                if (cur.equals(n.key)) {
                    throw new IllegalArgumentException("节点 " + n.key + " 并行分支内不能回到并行节点自身");
                }
                if (!"ACTION".equals(bn.type) && !"CONDITION".equals(bn.type)) {
                    throw new IllegalArgumentException("节点 " + n.key + " 并行分支内仅支持 ACTION/CONDITION 节点，不支持 "
                            + bn.type + "（" + cur + "）；审批/等待/子流程请放在并行节点之外");
                }
                if (bn.hasCompensate()) {
                    throw new IllegalArgumentException("节点 " + n.key + " 并行分支内的节点不支持补偿动作: " + cur);
                }
                if ("ACTION".equals(bn.type)) {
                    ActionDef def;
                    try {
                        def = ActionDef.resolve(bn.config, actions);
                    } catch (IllegalArgumentException e) {
                        throw new IllegalArgumentException("节点 " + cur + " 动作配置非法：" + e.getMessage());
                    }
                    if (def.isHighRisk()) {
                        throw new IllegalArgumentException("节点 " + n.key + " 并行分支内不支持高危动作（需人工审批）: " + cur);
                    }
                }
                if ("CONDITION".equals(bn.type)) {
                    for (PlaybookGraph.Branch b : bn.branches) {
                        if (b.next != null) {
                            queue.add(b.next);
                        }
                    }
                }
                if (bn.next != null) {
                    queue.add(bn.next);
                }
                if (bn.nextOnFailure != null) {
                    if (bn.nextOnFailure.equals(join)) {
                        throw new IllegalArgumentException("节点 " + cur + " 失败分支不能指向并行汇合节点（失败应终止本分支）");
                    }
                    queue.add(bn.nextOnFailure);
                }
            }
            for (String key : branchSet) {
                if (!used.add(key)) {
                    throw new IllegalArgumentException("节点 " + n.key + " 的多个并行分支共享了节点: " + key);
                }
            }
        }
    }

    private static List<String> extractBranchKeys(PlaybookGraph.Node n) {
        Object v = n.config.get("branches");
        List<String> out = new ArrayList<>();
        if (v instanceof List<?> list) {
            for (Object o : list) {
                if (o != null) {
                    out.add(String.valueOf(o));
                }
            }
        }
        return out;
    }

    /** DFS 三色判环（边：next / nextOnFailure / 条件分支 next） */
    private static void detectCycle(PlaybookGraph g) {
        Map<String, Integer> color = new HashMap<>();
        for (String key : g.nodes.keySet()) {
            if (!color.containsKey(key)) {
                dfs(g, key, color);
            }
        }
    }

    private static void dfs(PlaybookGraph g, String key, Map<String, Integer> color) {
        color.put(key, 1);
        PlaybookGraph.Node n = g.nodes.get(key);
        if (n != null) {
            List<String> outs = new ArrayList<>();
            if (n.next != null) {
                outs.add(n.next);
            }
            if (n.nextOnFailure != null) {
                outs.add(n.nextOnFailure);
            }
            for (PlaybookGraph.Branch b : n.branches) {
                if (b.next != null) {
                    outs.add(b.next);
                }
            }
            for (String to : outs) {
                if (!g.nodes.containsKey(to)) {
                    continue;
                }
                Integer c = color.get(to);
                if (c != null && c == 1) {
                    throw new IllegalArgumentException("剧本存在环路：" + key + " -> " + to + "（请确保 DAG 无环）");
                }
                if (c == null) {
                    dfs(g, to, color);
                }
            }
        }
        color.put(key, 2);
    }
}
