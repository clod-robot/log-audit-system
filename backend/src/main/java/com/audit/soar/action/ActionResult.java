package com.audit.soar.action;

import java.util.LinkedHashMap;
import java.util.Map;

/** 单个动作适配器的执行结果（成功标记、摘要、请求/响应留痕、可选输出变量） */
public record ActionResult(boolean success, String summary, String requestPayload, String responsePayload,
                           Map<String, Object> outputs) {

    public static ActionResult ok(String summary, String request, String response, Map<String, Object> outputs) {
        return new ActionResult(true, summary, request, response, outputs == null ? Map.of() : outputs);
    }

    public static ActionResult ok(String summary, String request, String response) {
        return ok(summary, request, response, Map.of());
    }

    public static ActionResult fail(String message, String request, String response) {
        return new ActionResult(false, message, request, response, Map.of());
    }

    public static ActionResult fail(String message) {
        return new ActionResult(false, message, null, null, Map.of());
    }

    public ActionResult withOutput(String key, Object value) {
        Map<String, Object> m = new LinkedHashMap<>(outputs);
        m.put(key, value);
        return new ActionResult(success, summary, requestPayload, responsePayload, m);
    }
}
