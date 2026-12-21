package com.audit.soar.action;

import com.audit.entity.ResponseAction;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/**
 * 动作定义（由动作目录 response_action 行或剧本节点内联 config 解析而来）。
 * 支持在节点 config 中用 actionId 引用目录动作，或用 actionType 等字段内联定义；config.params 覆盖参数。
 */
public class ActionDef {

    public static final Set<String> KNOWN_TYPES = Set.of(
            "WEBHOOK", "BLOCK_IP", "DISABLE_ACCOUNT", "ISOLATE_HOST", "NOTIFY", "CREATE_TICKET");
    /** 天生高危的动作类型：即使目录未标 HIGH，也必须人工审批 */
    public static final Set<String> HIGH_RISK_TYPES = Set.of("BLOCK_IP", "DISABLE_ACCOUNT", "ISOLATE_HOST");

    private static final ObjectMapper MAPPER = new ObjectMapper();

    public Long actionId;
    public String name;
    public String actionType;
    public String riskLevel;
    public String url;
    public String method;
    public String headersJson;
    public String bodyTemplate;
    public String authToken;
    public Integer timeoutMs;
    public Integer enabled;
    public Map<String, Object> params = new LinkedHashMap<>();

    public boolean isHighRisk() {
        return HIGH_RISK_TYPES.contains(actionType) || "HIGH".equalsIgnoreCase(riskLevel);
    }

    public static ActionDef from(ResponseAction a) {
        ActionDef d = new ActionDef();
        d.actionId = a.getId();
        d.name = a.getActionName();
        d.actionType = a.getActionType() == null || a.getActionType().isBlank()
                ? "WEBHOOK" : a.getActionType().trim().toUpperCase();
        d.riskLevel = a.getRiskLevel() == null || a.getRiskLevel().isBlank()
                ? "LOW" : a.getRiskLevel().trim().toUpperCase();
        d.url = a.getUrl();
        d.method = a.getMethod();
        d.headersJson = a.getHeadersJson();
        d.bodyTemplate = a.getBodyTemplate();
        d.authToken = a.getAuthToken();
        d.timeoutMs = a.getTimeoutMs();
        d.enabled = a.getEnabled();
        d.params = parseParams(a.getParamsJson());
        return d;
    }

    /** 从节点 config 解析动作定义：actionId 优先，否则内联 actionType；config.params 合并覆盖 */
    public static ActionDef resolve(Map<String, Object> config, Function<Long, ResponseAction> actionResolver) {
        if (config == null) {
            throw new IllegalArgumentException("动作节点缺少 config");
        }
        ActionDef def;
        Object idVal = config.get("actionId");
        if (idVal != null && !String.valueOf(idVal).isBlank() && !"null".equals(String.valueOf(idVal))) {
            long id;
            try {
                id = Long.parseLong(String.valueOf(idVal).trim());
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("actionId 非法: " + idVal);
            }
            ResponseAction a = actionResolver.apply(id);
            if (a == null) {
                throw new IllegalArgumentException("动作不存在: actionId=" + id);
            }
            if (a.getEnabled() != null && a.getEnabled() != 1) {
                throw new IllegalArgumentException("动作已停用: " + a.getActionName());
            }
            def = from(a);
        } else {
            def = inline(config);
        }
        Object extra = config.get("params");
        if (extra instanceof Map<?, ?> m) {
            for (Map.Entry<?, ?> e : m.entrySet()) {
                def.params.put(String.valueOf(e.getKey()), e.getValue());
            }
        }
        return def;
    }

    public static ActionDef inline(Map<String, Object> config) {
        ActionDef d = new ActionDef();
        d.actionType = config.get("actionType") == null ? "" : String.valueOf(config.get("actionType")).trim().toUpperCase();
        if (!KNOWN_TYPES.contains(d.actionType)) {
            throw new IllegalArgumentException("actionType 仅支持 " + KNOWN_TYPES + "（或使用 actionId 引用目录动作）");
        }
        d.name = config.get("name") == null ? d.actionType : String.valueOf(config.get("name"));
        d.riskLevel = config.get("riskLevel") == null ? "LOW" : String.valueOf(config.get("riskLevel")).trim().toUpperCase();
        d.url = str(config.get("url"));
        d.method = str(config.get("method"));
        d.headersJson = str(config.get("headersJson"));
        d.bodyTemplate = str(config.get("bodyTemplate"));
        d.authToken = str(config.get("authToken"));
        Integer t = PlaybookGraphInt.of(config.get("timeoutMs"));
        d.timeoutMs = t;
        Object params = config.get("params");
        if (params instanceof Map<?, ?> m) {
            for (Map.Entry<?, ?> e : m.entrySet()) {
                d.params.put(String.valueOf(e.getKey()), e.getValue());
            }
        } else if (params instanceof String s && !s.isBlank()) {
            d.params = parseParams(s);
        }
        return d;
    }

    public static Map<String, Object> parseParams(String json) {
        if (json == null || json.isBlank()) {
            return new LinkedHashMap<>();
        }
        try {
            Map<String, Object> m = MAPPER.readValue(json, new TypeReference<LinkedHashMap<String, Object>>() {
            });
            return m == null ? new LinkedHashMap<>() : m;
        } catch (Exception e) {
            throw new IllegalArgumentException("params_json 不是合法 JSON 对象");
        }
    }

    private static String str(Object o) {
        return o == null ? null : String.valueOf(o);
    }

    /** 小工具：解析整数配置，非法返回 null */
    static final class PlaybookGraphInt {
        static Integer of(Object v) {
            if (v == null) {
                return null;
            }
            if (v instanceof Number n) {
                return (int) Math.floor(n.doubleValue());
            }
            try {
                return (int) Math.floor(Double.parseDouble(String.valueOf(v).trim()));
            } catch (Exception e) {
                return null;
            }
        }
    }

    public List<String> riskTypes() {
        return List.copyOf(HIGH_RISK_TYPES);
    }
}
