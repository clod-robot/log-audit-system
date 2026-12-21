package com.audit.soar.action;

import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * BLOCK_IP：封禁/解封 IP（防火墙 / 安全组 API 适配）。
 * 目标 IP 取 params.ip，缺省取告警 sourceIp；params.op 支持 block/unblock（缺省 block）。
 * 接口地址由动作目录配置（url），统一走 SsrfSafeHttpClient；高危动作由引擎强制人工审批。
 */
@Component
public class BlockIpActionAdapter implements SoarActionAdapter {

    private static final String DEFAULT_BODY = "{\"action\":\"${op}\",\"ip\":\"${ip}\","
            + "\"durationMinutes\":\"${durationMinutes}\",\"reason\":\"SOAR:${playbookName}\",\"executionId\":\"${executionId}\"}";

    private final OutboundActions outbound;

    public BlockIpActionAdapter(OutboundActions outbound) {
        this.outbound = outbound;
    }

    @Override
    public String type() {
        return "BLOCK_IP";
    }

    @Override
    public ActionResult execute(ActionDef def, ActionContext ctx) {
        Map<String, Object> p = def.params == null ? Map.of() : def.params;
        String ip = firstNonBlank(param(p, "ip"), ctx.str("sourceIp"));
        if (ip == null || ip.isBlank()) {
            return ActionResult.fail("缺少封禁目标 IP（params.ip 或告警 sourceIp 为空）");
        }
        String op = firstNonBlank(param(p, "op"), "block");
        if (!"block".equalsIgnoreCase(op) && !"unblock".equalsIgnoreCase(op)) {
            return ActionResult.fail("params.op 仅支持 block/unblock");
        }
        String duration = firstNonBlank(param(p, "durationMinutes"), "60");
        if (!duration.matches("\\d{1,5}")) {
            return ActionResult.fail("params.durationMinutes 必须为数字（分钟）");
        }
        Map<String, Object> extra = new LinkedHashMap<>();
        extra.put("ip", ip);
        extra.put("op", op.toLowerCase());
        extra.put("durationMinutes", duration);
        ActionContext c = ctx.withVars(extra);
        String body = def.bodyTemplate == null || def.bodyTemplate.isBlank()
                ? TemplateRenderer.renderJson(DEFAULT_BODY, c.vars())
                : TemplateRenderer.renderJson(def.bodyTemplate, c.vars());
        if (def.url == null || def.url.isBlank()) {
            return ActionResult.fail("未配置封禁接口地址（动作目录 url 为空）", body, null);
        }
        ActionResult r = outbound.post(def, c, def.url, def.method == null ? "POST" : def.method, body);
        if (r.success() && !c.dryRun() && "unblock".equalsIgnoreCase(op)) {
            return r.withOutput("unblockedIp", ip);
        }
        return r.success() && !c.dryRun() ? r.withOutput("blockedIp", ip) : r;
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
