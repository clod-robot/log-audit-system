package com.audit.soar;

import com.audit.entity.*;
import com.audit.mapper.IncidentMapper;
import com.audit.mapper.IncidentTimelineMapper;
import com.audit.mapper.NotificationMessageMapper;
import com.audit.soar.action.*;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

/** R4 动作目录适配器：模板渲染 / 演练模式 / 出站调用 / 站内通知 / 工单创建 */
class SoarActionAdaptersTest {

    static class FakeOutbound extends OutboundActions {
        final List<String> calls = new java.util.ArrayList<>();
        final List<Map<String, String>> headers = new java.util.ArrayList<>();
        final List<String> bodies = new java.util.ArrayList<>();
        HttpOutcome next = new HttpOutcome(200, "{\"ok\":true}");
        RuntimeException error;

        @Override
        public HttpOutcome call(String url, String method, String body, Map<String, String> h, int timeoutMs) {
            calls.add(method + " " + url);
            headers.add(h);
            bodies.add(body);
            if (error != null) {
                throw error;
            }
            return next;
        }
    }

    private FakeOutbound outbound;
    private NotificationMessageMapper messageMapper;
    private IncidentMapper incidentMapper;
    private IncidentTimelineMapper timelineMapper;

    @BeforeEach
    void setUp() {
        outbound = new FakeOutbound();
        messageMapper = mock(NotificationMessageMapper.class);
        incidentMapper = mock(IncidentMapper.class);
        timelineMapper = mock(IncidentTimelineMapper.class);
    }

    private static Map<String, Object> vars() {
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("alertId", 11L);
        v.put("alertTitle", "暴力破解登录");
        v.put("alertType", "暴力破解");
        v.put("threatLevel", 5);
        v.put("sourceIp", "203.0.113.9");
        v.put("destIp", "10.0.0.5");
        v.put("userName", "alice");
        v.put("hostName", "web-01");
        v.put("assetName", "web-01");
        v.put("playbookName", "高危封禁");
        v.put("executionId", 99L);
        return v;
    }

    private static ActionDef def(String type, String url) {
        ResponseAction a = new ResponseAction();
        a.setId(1L);
        a.setActionName("动作-" + type);
        a.setActionType(type);
        a.setRiskLevel("LOW");
        a.setUrl(url);
        a.setMethod("POST");
        a.setEnabled(1);
        return ActionDef.from(a);
    }

    private static ActionContext ctx(boolean dryRun) {
        return new ActionContext(vars(), dryRun, 99L, "node1", "tester");
    }

    // ==================== 模板与出站 ====================

    @Test
    void templateRendererEscapesJsonAndRendersPlain() {
        Map<String, Object> v = new LinkedHashMap<>(vars());
        v.put("raw", "a\"b\\c");
        assertEquals("{\"ip\":\"203.0.113.9\",\"raw\":\"a\\\"b\\\\c\"}",
                TemplateRenderer.renderJson("{\"ip\":\"${sourceIp}\",\"raw\":\"${raw}\"}", v));
        assertEquals("标题：暴力破解登录（203.0.113.9）", TemplateRenderer.renderPlain("标题：${alertTitle}（${sourceIp}）", v));
        assertEquals("", TemplateRenderer.renderPlain("${missing}", v));
        assertEquals("x", TemplateRenderer.renderPlain("${nested.a}", Map.of("nested", Map.of("a", "x"))));
    }

    @Test
    void outboundRejectsInvalidUrlAndMethod() {
        OutboundActions real = new OutboundActions();
        assertEquals(false, real.post(def("WEBHOOK", null), ctx(false), null, "POST", "{}").success());
        assertEquals(false, real.post(def("WEBHOOK", "ftp://x"), ctx(false), "ftp://x", "POST", "{}").success());
        assertEquals(false, real.post(def("WEBHOOK", "https://x"), ctx(false), "https://x", "GET", "{}").success());
    }

    @Test
    void webhookDryRunDoesNotCallOutbound() {
        WebhookActionAdapter adapter = new WebhookActionAdapter(outbound);
        ActionDef d = def("WEBHOOK", "https://hook.example.com/x");
        d.bodyTemplate = "{\"ip\":\"${sourceIp}\"}";
        ActionResult r = adapter.execute(d, ctx(true));
        assertTrue(r.success());
        assertTrue(r.summary().contains("dry-run"));
        assertEquals("{\"ip\":\"203.0.113.9\"}", r.requestPayload());
        assertTrue(outbound.calls.isEmpty());
    }

    @Test
    void webhookRealCallSendsHeadersAndHandlesHttpErrors() {
        WebhookActionAdapter adapter = new WebhookActionAdapter(outbound);
        ActionDef d = def("WEBHOOK", "https://hook.example.com/x");
        d.authToken = "tok";
        d.headersJson = "{\"X-Trace\":\"abc\"}";
        d.bodyTemplate = "{\"user\":\"${userName}\"}";
        ActionResult ok = adapter.execute(d, ctx(false));
        assertTrue(ok.success());
        assertEquals(List.of("POST https://hook.example.com/x"), outbound.calls);
        assertEquals("Bearer tok", outbound.headers.get(0).get("Authorization"));
        assertEquals("abc", outbound.headers.get(0).get("X-Trace"));
        assertEquals("{\"user\":\"alice\"}", outbound.bodies.get(0));
        assertTrue(ok.summary().contains("200"));

        outbound.next = new OutboundActions.HttpOutcome(503, "busy");
        ActionResult bad = adapter.execute(d, ctx(false));
        assertFalse(bad.success());
        assertTrue(bad.summary().contains("HTTP 503"));

        outbound.error = new IllegalStateException("connect timeout");
        ActionResult err = adapter.execute(d, ctx(false));
        assertFalse(err.success());
        assertTrue(err.summary().contains("connect timeout"));
    }

    @Test
    void webhookDefaultBodyContainsAlertFields() {
        WebhookActionAdapter adapter = new WebhookActionAdapter(outbound);
        ActionResult r = adapter.execute(def("WEBHOOK", "https://hook.example.com/x"), ctx(false));
        assertTrue(r.success());
        assertTrue(outbound.bodies.get(0).contains("\"sourceIp\":\"203.0.113.9\""));
        assertTrue(outbound.bodies.get(0).contains("\"alertTitle\":\"暴力破解登录\""));
    }

    // ==================== 高危动作适配器 ====================

    @Test
    void blockIpValidatesAndExecutes() {
        BlockIpActionAdapter adapter = new BlockIpActionAdapter(outbound);
        ActionDef d = def("BLOCK_IP", "https://fw.example.com/block");
        ActionResult r = adapter.execute(d, ctx(true));
        assertTrue(r.success());
        assertTrue(r.summary().contains("dry-run"));
        assertTrue(r.requestPayload().contains("\"action\":\"block\""));
        assertTrue(r.requestPayload().contains("\"ip\":\"203.0.113.9\""));
        assertTrue(outbound.calls.isEmpty());

        ActionResult real = adapter.execute(d, ctx(false));
        assertTrue(real.success());
        assertEquals(List.of("POST https://fw.example.com/block"), outbound.calls);
        assertEquals("203.0.113.9", real.outputs().get("blockedIp"));

        d.params.put("op", "unblock");
        d.params.put("durationMinutes", "30");
        ActionResult unblock = adapter.execute(d, ctx(false));
        assertTrue(unblock.success());
        assertTrue(outbound.bodies.get(outbound.bodies.size() - 1).contains("\"action\":\"unblock\""));
        assertEquals("203.0.113.9", unblock.outputs().get("unblockedIp"));

        d.params.put("op", "drop");
        assertFalse(adapter.execute(d, ctx(false)).success());
        d.params.remove("op");
        d.params.put("durationMinutes", "abc");
        assertFalse(adapter.execute(d, ctx(false)).success());

        ActionContext noIp = new ActionContext(new LinkedHashMap<>(), false, 1L, "n", "t");
        assertFalse(adapter.execute(d, noIp).success());

        ActionDef noUrl = def("BLOCK_IP", null);
        ActionResult fail = adapter.execute(noUrl, ctx(true));
        assertFalse(fail.success());
        assertTrue(fail.summary().contains("未配置封禁接口地址"));
    }

    @Test
    void disableAccountValidatesAndExecutes() {
        DisableAccountActionAdapter adapter = new DisableAccountActionAdapter(outbound);
        ActionDef d = def("DISABLE_ACCOUNT", "https://iam.example.com/disable");
        ActionResult dry = adapter.execute(d, ctx(true));
        assertTrue(dry.success());
        assertTrue(dry.requestPayload().contains("\"account\":\"alice\""));
        assertTrue(outbound.calls.isEmpty());

        ActionResult real = adapter.execute(d, ctx(false));
        assertTrue(real.success());
        assertEquals("alice", real.outputs().get("disabledAccount"));

        ActionResult noUser = adapter.execute(d, new ActionContext(new LinkedHashMap<>(), false, 1L, "n", "t"));
        assertFalse(noUser.success());
        assertTrue(noUser.summary().contains("缺少待禁用账号"));

        assertFalse(adapter.execute(def("DISABLE_ACCOUNT", null), ctx(false)).success());
    }

    @Test
    void isolateHostReservedAdapterBehavesAsDesigned() {
        IsolateHostActionAdapter adapter = new IsolateHostActionAdapter(outbound);
        ActionDef noUrl = def("ISOLATE_HOST", null);
        ActionResult dry = adapter.execute(noUrl, ctx(true));
        assertTrue(dry.success());
        assertTrue(dry.summary().contains("预留适配器"));
        assertTrue(outbound.calls.isEmpty());

        ActionResult realNoUrl = adapter.execute(noUrl, ctx(false));
        assertFalse(realNoUrl.success());
        assertTrue(realNoUrl.summary().contains("预留适配器"));

        ActionDef withUrl = def("ISOLATE_HOST", "https://edr.example.com/isolate");
        ActionResult real = adapter.execute(withUrl, ctx(false));
        assertTrue(real.success());
        assertTrue(outbound.bodies.get(0).contains("\"host\":\"web-01\""));
        assertEquals("web-01", real.outputs().get("isolatedHost"));

        ActionContext noHost = new ActionContext(new LinkedHashMap<>(), false, 1L, "n", "t");
        assertFalse(adapter.execute(withUrl, noHost).success());
    }

    // ==================== 站内通知与工单 ====================

    @Test
    void notifyDryRunThenRealInsert() {
        NotifyActionAdapter adapter = new NotifyActionAdapter(messageMapper);
        ActionDef d = def("NOTIFY", null);
        d.params.put("recipient", "soc-team");
        d.params.put("title", "【SOAR】${alertTitle}");

        ActionResult dry = adapter.execute(d, ctx(true));
        assertTrue(dry.success());
        verifyNoInteractions(messageMapper);

        ActionResult real = adapter.execute(d, ctx(false));
        assertTrue(real.success());
        ArgumentCaptor<NotificationMessage> cap = ArgumentCaptor.forClass(NotificationMessage.class);
        verify(messageMapper).insert(cap.capture());
        NotificationMessage m = cap.getValue();
        assertEquals("【SOAR】暴力破解登录", m.getTitle());
        assertEquals("soc-team", m.getRecipient());
        assertEquals(5, m.getLevel());
        assertEquals(11L, m.getAlertId());
        assertEquals("MESSAGE", m.getChannelType());
        assertEquals("203.0.113.9", m.getSourceIp());
        assertEquals("alice", m.getUserName());
        assertTrue(m.getContent().contains("高危封禁"));
        assertTrue(m.getContent().contains("99"));
        assertEquals(m.getId(), real.outputs().get("notificationId"));
    }

    @Test
    void createTicketDryRunThenRealInsertIncidentAndTimeline() {
        CreateTicketActionAdapter adapter = new CreateTicketActionAdapter(incidentMapper, timelineMapper);
        ActionDef d = def("CREATE_TICKET", null);
        d.params.put("title", "工单：${alertTitle}");

        ActionResult dry = adapter.execute(d, ctx(true));
        assertTrue(dry.success());
        assertTrue(dry.summary().contains("dry-run"));
        verifyNoInteractions(incidentMapper, timelineMapper);

        ActionResult real = adapter.execute(d, ctx(false));
        assertTrue(real.success());
        ArgumentCaptor<Incident> ic = ArgumentCaptor.forClass(Incident.class);
        verify(incidentMapper).insert(ic.capture());
        Incident inc = ic.getValue();
        assertTrue(inc.getIncidentNo().startsWith("TKT-"));
        assertEquals("工单：暴力破解登录", inc.getTitle());
        assertEquals(5, inc.getSeverity());
        assertEquals("NEW", inc.getStatus());
        assertEquals("203.0.113.9", inc.getSourceIp());
        assertEquals("alice", inc.getUserName());
        assertEquals("web-01", inc.getAssetName());
        assertEquals(0, inc.getAlertCount());
        assertNotNull(inc.getSlaDueTime());
        assertTrue(inc.getSlaDueTime().isAfter(java.time.LocalDateTime.now().plusHours(47)));
        assertTrue(inc.getSlaDueTime().isBefore(java.time.LocalDateTime.now().plusHours(49)));
        assertTrue(real.outputs().containsKey("ticketNo"));

        ArgumentCaptor<IncidentTimeline> tc = ArgumentCaptor.forClass(IncidentTimeline.class);
        verify(timelineMapper).insert(tc.capture());
        assertEquals("NOTE", tc.getValue().getItemType());
        assertTrue(tc.getValue().getContent().contains("高危封禁"));
        assertEquals("tester", tc.getValue().getOperator());
    }

    @Test
    void registryDispatchesByTypeAndAuditTargets() {
        SoarActionRegistry registry = new SoarActionRegistry(List.of(
                new WebhookActionAdapter(outbound), new BlockIpActionAdapter(outbound),
                new DisableAccountActionAdapter(outbound), new IsolateHostActionAdapter(outbound),
                new NotifyActionAdapter(messageMapper), new CreateTicketActionAdapter(incidentMapper, timelineMapper)));
        assertEquals(6, registry.types().size());
        assertNotNull(registry.get("block_ip"));
        assertNull(registry.get("nope"));
        assertTrue(registry.get("BLOCK_IP") instanceof BlockIpActionAdapter);
        assertEquals("203.0.113.9", ActionTargets.of(def("BLOCK_IP", null), vars()));
        assertEquals("alice", ActionTargets.of(def("DISABLE_ACCOUNT", null), vars()));
        assertEquals("web-01", ActionTargets.of(def("ISOLATE_HOST", null), vars()));
        assertEquals("消息中心", ActionTargets.of(def("NOTIFY", null), vars()));
    }
}
