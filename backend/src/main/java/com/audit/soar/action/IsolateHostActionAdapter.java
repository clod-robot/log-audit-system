package com.audit.soar.action;

import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * ISOLATE_HOST：隔离主机（EDR / 终端管理 API 适配接口预留）。
 * 目标主机取 params.host，缺省取告警 hostName / assetName。
 * 适配器与请求模板已就绪：在动作目录配置接口地址后即可对接 EDR；未配置地址时演练模式记录计划请求，真实执行明确失败。
 */
@Component
public class IsolateHostActionAdapter implements SoarActionAdapter {

    private static final String DEFAULT_BODY = "{\"action\":\"isolate\",\"host\":\"${host}\","
            + "\"reason\":\"SOAR:${playbookName}\",\"executionId\":\"${executionId}\"}";

    private final OutboundActions outbound;

    public IsolateHostActionAdapter(OutboundActions outbound) {
        this.outbound = outbound;
    }

    @Override
    public String type() {
        return "ISOLATE_HOST";
    }

    @Override
    public ActionResult execute(ActionDef def, ActionContext ctx) {
        Map<String, Object> p = def.params == null ? Map.of() : def.params;
        String host = firstNonBlank(param(p, "host"), ctx.str("hostName"), ctx.str("assetName"));
        if (host == null || host.isBlank()) {
            return ActionResult.fail("缺少隔离目标主机（params.host / 告警 hostName / assetName 均为空）");
        }
        Map<String, Object> extra = new LinkedHashMap<>();
        extra.put("host", host);
        extra.put("op", "isolate");
        ActionContext c = ctx.withVars(extra);
        String body = def.bodyTemplate == null || def.bodyTemplate.isBlank()
                ? TemplateRenderer.renderJson(DEFAULT_BODY, c.vars())
                : TemplateRenderer.renderJson(def.bodyTemplate, c.vars());
        if (def.url == null || def.url.isBlank()) {
            if (c.dryRun()) {
                return ActionResult.ok("dry-run：预留适配器（未配置隔离主机接口地址），仅记录计划请求", body, null);
            }
            return ActionResult.fail("隔离主机接口未配置（预留适配器，请在动作目录填写 EDR 接口地址）", body, null);
        }
        ActionResult r = outbound.post(def, c, def.url, def.method == null ? "POST" : def.method, body);
        return r.success() && !c.dryRun() ? r.withOutput("isolatedHost", host) : r;
    }

    private static String param(Map<String, Object> p, String k) {
        Object v = p.get(k);
        return v == null ? null : String.valueOf(v);
    }

    private static String firstNonBlank(String... vals) {
        for (String v : vals) {
            if (v != null && !v.isBlank()) {
                return v;
            }
        }
        return null;
    }
}
