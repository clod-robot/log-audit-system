package com.audit.soar.action;

import java.util.function.Function;
import java.util.Map;
import java.util.Set;

/**
 * 动作目标对象提取（用于审批记录展示与高危操作留痕）：
 * BLOCK_IP → IP、DISABLE_ACCOUNT → 账号、ISOLATE_HOST → 主机，其余返回告警标识。
 */
public final class ActionTargets {

    private ActionTargets() {
    }

    public static String of(ActionDef def, Map<String, Object> vars) {
        if (def == null) {
            return "-";
        }
        String t = def.actionType == null ? "" : def.actionType;
        Map<String, Object> params = def.params == null ? Map.of() : def.params;
        switch (t) {
            case "BLOCK_IP":
                return firstNonBlank(param(params, "ip"), str(vars.get("sourceIp")), "-");
            case "DISABLE_ACCOUNT":
                return firstNonBlank(param(params, "account"), str(vars.get("userName")), "-");
            case "ISOLATE_HOST":
                return firstNonBlank(param(params, "host"), str(vars.get("hostName")),
                        str(vars.get("assetName")), "-");
            case "NOTIFY":
                return firstNonBlank(param(params, "recipient"), "消息中心");
            case "CREATE_TICKET":
                return firstNonBlank(str(vars.get("alertTitle")), str(vars.get("alertType")), "-");
            default:
                return firstNonBlank(str(vars.get("alertTitle")), str(vars.get("eventId")), "-");
        }
    }

    private static String param(Map<String, Object> params, String key) {
        Object v = params.get(key);
        return v == null ? null : String.valueOf(v);
    }

    private static String str(Object o) {
        return o == null ? null : String.valueOf(o);
    }

    private static String firstNonBlank(String... vals) {
        for (String v : vals) {
            if (v != null && !v.isBlank()) {
                return v;
            }
        }
        return "-";
    }

    /** 供校验器/引擎判断动作类型是否属于高危族 */
    public static boolean isHighRiskType(String type) {
        return type != null && Set.of("BLOCK_IP", "DISABLE_ACCOUNT", "ISOLATE_HOST").contains(type);
    }

    /** 目标变量名（动作默认模板中的占位符 key） */
    public static String targetVar(String actionType) {
        return switch (actionType) {
            case "BLOCK_IP" -> "ip";
            case "DISABLE_ACCOUNT" -> "account";
            case "ISOLATE_HOST" -> "host";
            default -> "alertTitle";
        };
    }

    public static Function<ActionDef, String> extractor() {
        return d -> of(d, Map.of());
    }
}
