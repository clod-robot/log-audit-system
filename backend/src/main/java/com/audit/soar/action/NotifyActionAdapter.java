package com.audit.soar.action;

import com.audit.entity.NotificationMessage;
import com.audit.mapper.NotificationMessageMapper;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * NOTIFY：发站内通知（写入消息中心 notification_message，走既有消息中心页面）。
 * params.recipient 指定接收人/渠道描述（缺省「消息中心」），params.title / bodyTemplate 自定义标题与内容。
 */
@Component
public class NotifyActionAdapter implements SoarActionAdapter {

    private static final String DEFAULT_CONTENT = "SOAR 剧本「${playbookName}」已处理告警：${alertTitle}（源IP ${sourceIp}，账号 ${userName}），执行编号 ${executionId}";

    private final NotificationMessageMapper messageMapper;

    public NotifyActionAdapter(NotificationMessageMapper messageMapper) {
        this.messageMapper = messageMapper;
    }

    @Override
    public String type() {
        return "NOTIFY";
    }

    @Override
    public ActionResult execute(ActionDef def, ActionContext ctx) {
        Map<String, Object> vars = ctx.vars();
        Map<String, Object> p = def.params == null ? Map.of() : def.params;
        String recipient = TemplateRenderer.renderPlain(firstNonBlank(param(p, "recipient"), "消息中心"), vars);
        if (recipient.isBlank()) {
            recipient = "消息中心";
        }
        String titleTpl = firstNonBlank(param(p, "title"), def.name == null ? null : def.name + "：${alertTitle}",
                "SOAR 剧本通知：${alertTitle}");
        String contentTpl = def.bodyTemplate == null || def.bodyTemplate.isBlank() ? DEFAULT_CONTENT : def.bodyTemplate;
        String title = TemplateRenderer.limit(TemplateRenderer.renderPlain(titleTpl, vars), 255);
        String content = TemplateRenderer.limit(TemplateRenderer.renderPlain(contentTpl, vars), 2000);
        String planned = "title=" + title + "; recipient=" + recipient + "; content=" + content;
        if (ctx.dryRun()) {
            return ActionResult.ok("dry-run：计划发送站内通知给「" + recipient + "」", planned, null);
        }
        NotificationMessage m = new NotificationMessage();
        m.setTitle(title);
        m.setContent(content);
        m.setLevel(level(vars.get("threatLevel")));
        m.setAlertType(str(vars.get("alertType")));
        m.setSourceIp(str(vars.get("sourceIp")));
        m.setUserName(str(vars.get("userName")));
        m.setAlertId(longOf(vars.get("alertId")));
        m.setChannelType("MESSAGE");
        m.setRecipient(TemplateRenderer.limit(recipient, 200));
        m.setStatus(0);
        messageMapper.insert(m);
        return ActionResult.ok("站内通知已发送给「" + recipient + "」", planned, "messageId=" + m.getId())
                .withOutput("notificationId", m.getId());
    }

    private static int level(Object v) {
        if (v instanceof Number n) {
            return Math.max(1, Math.min(5, n.intValue()));
        }
        try {
            return Math.max(1, Math.min(5, Integer.parseInt(String.valueOf(v))));
        } catch (Exception e) {
            return 3;
        }
    }

    private static Long longOf(Object v) {
        if (v instanceof Number n) {
            return n.longValue();
        }
        try {
            return v == null ? null : Long.parseLong(String.valueOf(v));
        } catch (Exception e) {
            return null;
        }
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
