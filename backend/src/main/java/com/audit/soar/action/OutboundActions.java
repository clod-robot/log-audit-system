package com.audit.soar.action;

import com.audit.security.SsrfSafeHttpClient;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * 动作出站统一入口：所有 HTTP 类动作（Webhook / 封禁 IP / 禁用账号 / 隔离主机 / 建单回调）
 * 一律走 {@link SsrfSafeHttpClient}（防 DNS rebinding、禁止重定向、仅 http/https），
 * 模板变量经 JSON 转义后注入，避免请求体注入；演练模式只返回计划请求不发起调用。
 */
@Component
public class OutboundActions {

    private static final Set<String> METHODS = Set.of("POST", "PUT", "PATCH");

    /** 可替换的出站调用（单测注入替身，生产走 SsrfSafeHttpClient） */
    public record HttpOutcome(int code, String body) {
    }

    public HttpOutcome call(String url, String method, String body, Map<String, String> headers, int timeoutMs) {
        SsrfSafeHttpClient.HttpResult r = SsrfSafeHttpClient.request(url, method, body, headers, timeoutMs);
        return new HttpOutcome(r.statusCode(), r.body());
    }

    public ActionResult post(ActionDef def, ActionContext ctx, String urlTemplate, String methodTemplate, String bodyTemplate) {
        Map<String, Object> vars = ctx.vars();
        String url = TemplateRenderer.renderPlain(urlTemplate, vars);
        String method = methodTemplate == null || methodTemplate.isBlank() ? "POST" : methodTemplate.trim().toUpperCase();
        String body = bodyTemplate == null ? "{}" : bodyTemplate;
        if (url == null || url.isBlank()) {
            return ActionResult.fail("动作未配置接口地址（url）");
        }
        if (!url.matches("https?://.*")) {
            return ActionResult.fail("动作接口地址仅允许 http/https");
        }
        if (!METHODS.contains(method)) {
            return ActionResult.fail("动作 HTTP 方法仅支持 " + METHODS);
        }
        if (ctx.dryRun()) {
            return ActionResult.ok("dry-run：计划调用 " + method + " " + url + "（未实际发起）", body, null);
        }
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE);
        for (Map.Entry<String, Object> e : TemplateRenderer.parseMap(def.headersJson).entrySet()) {
            String key = sanitizeHeader(e.getKey());
            String value = sanitizeHeader(String.valueOf(e.getValue()));
            if (!key.isBlank()) {
                headers.put(key, value);
            }
        }
        if (def.authToken != null && !def.authToken.isBlank()) {
            headers.put(HttpHeaders.AUTHORIZATION, "Bearer " + sanitizeHeader(def.authToken));
        }
        int timeout = def.timeoutMs == null ? 5000 : Math.max(500, Math.min(30000, def.timeoutMs));
        try {
            HttpOutcome out = call(url, method, body, headers, timeout);
            String resp = TemplateRenderer.limit(out.body(), 2000);
            if (out.code() >= 200 && out.code() < 300) {
                return ActionResult.ok("HTTP " + out.code() + " 调用成功", body, resp);
            }
            return ActionResult.fail("HTTP " + out.code() + " 调用失败", body, resp);
        } catch (Exception e) {
            String msg = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            return ActionResult.fail("出站调用异常: " + TemplateRenderer.limit(msg, 300), body, null);
        }
    }

    private static String sanitizeHeader(String s) {
        String cleaned = s == null ? "" : s.replaceAll("[\\r\\n]", "");
        return cleaned.substring(0, Math.min(512, cleaned.length()));
    }
}
