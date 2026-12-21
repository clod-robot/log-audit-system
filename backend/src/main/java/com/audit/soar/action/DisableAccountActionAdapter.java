package com.audit.soar.action;

import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.Map;

/** DISABLE_ACCOUNT：禁用账号（IAM / AD API 适配）。目标账号取 params.account，缺省取告警 userName。高危动作。 */
@Component
public class DisableAccountActionAdapter implements SoarActionAdapter {

    private static final String DEFAULT_BODY = "{\"action\":\"disable\",\"account\":\"${account}\","
            + "\"reason\":\"SOAR:${playbookName}\",\"executionId\":\"${executionId}\"}";

    private final OutboundActions outbound;

    public DisableAccountActionAdapter(OutboundActions outbound) {
        this.outbound = outbound;
    }

    @Override
    public String type() {
        return "DISABLE_ACCOUNT";
    }

    @Override
    public ActionResult execute(ActionDef def, ActionContext ctx) {
        Map<String, Object> p = def.params == null ? Map.of() : def.params;
        String account = firstNonBlank(param(p, "account"), ctx.str("userName"));
        if (account == null || account.isBlank()) {
            return ActionResult.fail("缺少待禁用账号（params.account 或告警 userName 为空）");
        }
        Map<String, Object> extra = new LinkedHashMap<>();
        extra.put("account", account);
        extra.put("op", "disable");
        ActionContext c = ctx.withVars(extra);
        String body = def.bodyTemplate == null || def.bodyTemplate.isBlank()
                ? TemplateRenderer.renderJson(DEFAULT_BODY, c.vars())
                : TemplateRenderer.renderJson(def.bodyTemplate, c.vars());
        if (def.url == null || def.url.isBlank()) {
            return ActionResult.fail("未配置账号管理接口地址（动作目录 url 为空）", body, null);
        }
        ActionResult r = outbound.post(def, c, def.url, def.method == null ? "POST" : def.method, body);
        return r.success() && !c.dryRun() ? r.withOutput("disabledAccount", account) : r;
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
