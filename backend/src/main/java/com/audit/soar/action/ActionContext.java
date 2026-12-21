package com.audit.soar.action;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 动作执行上下文：变量表（告警变量 + 剧本变量 + 节点 params 覆盖）、演练标记与执行标识。
 */
public class ActionContext {

    private final Map<String, Object> vars;
    private final boolean dryRun;
    private final Long executionId;
    private final String nodeKey;
    private final String operator;

    public ActionContext(Map<String, Object> vars, boolean dryRun, Long executionId, String nodeKey, String operator) {
        this.vars = vars;
        this.dryRun = dryRun;
        this.executionId = executionId;
        this.nodeKey = nodeKey;
        this.operator = operator;
    }

    public Map<String, Object> vars() {
        return vars;
    }

    public boolean dryRun() {
        return dryRun;
    }

    public Long executionId() {
        return executionId;
    }

    public String nodeKey() {
        return nodeKey;
    }

    public String operator() {
        return operator;
    }

    /** 派生新的上下文（追加/覆盖变量，原上下文不变） */
    public ActionContext withVars(Map<String, Object> extra) {
        Map<String, Object> merged = new LinkedHashMap<>(vars);
        if (extra != null) {
            merged.putAll(extra);
        }
        return new ActionContext(merged, dryRun, executionId, nodeKey, operator);
    }

    public String str(String key) {
        Object v = vars.get(key);
        return v == null ? null : String.valueOf(v);
    }
}
