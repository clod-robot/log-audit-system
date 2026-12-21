package com.audit.soar.action;

import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.Map;

/** WEBHOOK：通用回调，请求体按 bodyTemplate 渲染（占位符 JSON 转义） */
@Component
public class WebhookActionAdapter implements SoarActionAdapter {

    private final OutboundActions outbound;

    public WebhookActionAdapter(OutboundActions outbound) {
        this.outbound = outbound;
    }

    @Override
    public String type() {
        return "WEBHOOK";
    }

    @Override
    public ActionResult execute(ActionDef def, ActionContext ctx) {
        String body = def.bodyTemplate == null || def.bodyTemplate.isBlank()
                ? defaultBody(ctx) : TemplateRenderer.renderJson(def.bodyTemplate, ctx.vars());
        return outbound.post(def, ctx, def.url, def.method, body);
    }

    private String defaultBody(ActionContext ctx) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (String k : new String[]{"eventId", "alertTitle", "alertType", "threatLevel", "riskScore",
                "sourceIp", "destIp", "userName", "hostName", "assetName", "playbookCode", "playbookName", "executionId"}) {
            if (ctx.vars().containsKey(k)) {
                m.put(k, ctx.vars().get(k));
            }
        }
        try {
            return PlaybookGraphJson.write(m);
        } catch (Exception e) {
            return "{}";
        }
    }
}
