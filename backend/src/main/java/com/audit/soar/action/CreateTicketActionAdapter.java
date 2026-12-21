package com.audit.soar.action;

import com.audit.entity.Incident;
import com.audit.entity.IncidentTimeline;
import com.audit.mapper.IncidentMapper;
import com.audit.mapper.IncidentTimelineMapper;
import org.springframework.stereotype.Component;

import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Map;

/**
 * CREATE_TICKET：创建工单（落内部事件工单表 security_incident，事件中心可见、可分配/闭环）。
 * params.title 自定义工单标题模板；严重度取告警 threatLevel（缺省 3）。
 */
@Component
public class CreateTicketActionAdapter implements SoarActionAdapter {

    private static final SecureRandom RANDOM = new SecureRandom();

    private final IncidentMapper incidentMapper;
    private final IncidentTimelineMapper timelineMapper;

    public CreateTicketActionAdapter(IncidentMapper incidentMapper, IncidentTimelineMapper timelineMapper) {
        this.incidentMapper = incidentMapper;
        this.timelineMapper = timelineMapper;
    }

    @Override
    public String type() {
        return "CREATE_TICKET";
    }

    @Override
    public ActionResult execute(ActionDef def, ActionContext ctx) {
        Map<String, Object> vars = ctx.vars();
        Map<String, Object> p = def.params == null ? Map.of() : def.params;
        String titleTpl = firstNonBlank(param(p, "title"), "SOAR 工单：${alertTitle}");
        String title = TemplateRenderer.limit(TemplateRenderer.renderPlain(titleTpl, vars).trim(), 120);
        if (title.isBlank()) {
            title = "SOAR 工单";
        }
        int severity = severity(vars.get("threatLevel"));
        String planned = "title=" + title + "; severity=" + severity;
        if (ctx.dryRun()) {
            return ActionResult.ok("dry-run：计划创建工单「" + title + "」", planned, null);
        }
        LocalDateTime now = LocalDateTime.now();
        Incident inc = new Incident();
        inc.setIncidentNo("TKT-" + java.time.format.DateTimeFormatter.ofPattern("yyyyMMdd").format(now)
                + "-" + String.format("%06X", RANDOM.nextInt(0x1000000)));
        inc.setTitle(title);
        inc.setSeverity(severity);
        inc.setStatus("NEW");
        inc.setRuleFamily(str(vars.get("alertType")));
        inc.setSourceIp(str(vars.get("sourceIp")));
        inc.setUserName(str(vars.get("userName")));
        inc.setAssetName(str(vars.get("assetName")));
        inc.setAlertCount(0);
        inc.setFirstAlertTime(now);
        inc.setLastAlertTime(now);
        inc.setSlaDueTime(now.plusHours(slaHours(severity)));
        inc.setDeleted(0L);
        incidentMapper.insert(inc);

        IncidentTimeline tl = new IncidentTimeline();
        tl.setIncidentId(inc.getId());
        tl.setItemType(IncidentTimeline.TYPE_NOTE);
        tl.setContent("SOAR 剧本「" + vars.getOrDefault("playbookName", "") + "」创建工单（执行 #"
                + vars.getOrDefault("executionId", "") + "）");
        tl.setOperator(ctx.operator() == null || ctx.operator().isBlank() ? "SOAR" : ctx.operator());
        timelineMapper.insert(tl);

        return ActionResult.ok("工单已创建：" + inc.getIncidentNo(), planned, "incidentId=" + inc.getId())
                .withOutput("ticketNo", inc.getIncidentNo())
                .withOutput("incidentId", inc.getId());
    }

    private static int severity(Object v) {
        try {
            int n = v instanceof Number num ? num.intValue() : Integer.parseInt(String.valueOf(v));
            return Math.max(1, Math.min(5, n));
        } catch (Exception e) {
            return 3;
        }
    }

    private static int slaHours(int severity) {
        return severity <= 2 ? 4 : severity == 3 ? 24 : 48;
    }

    private static String str(Object v) {
        return v == null ? null : String.valueOf(v);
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
