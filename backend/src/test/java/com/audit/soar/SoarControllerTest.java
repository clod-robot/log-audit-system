package com.audit.soar;

import com.audit.collector.cloud.CloudSecretCipher;
import com.audit.common.PageResult;
import com.audit.common.Result;
import com.audit.entity.*;
import com.audit.mapper.ResponseActionMapper;
import com.audit.mapper.SoarApprovalMapper;
import com.audit.mapper.SoarExecutionMapper;
import com.audit.mapper.SoarNodeRunMapper;
import com.audit.mapper.SoarPlaybookMapper;
import com.audit.security.DataScopeHelper;
import com.audit.soar.action.ActionSecretService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;

import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** R4 SOAR 控制器：参数校验、动作目录保存、审批决定解析、分页夹取、CSV 导出（BOM/转义/表头） */
class SoarControllerTest {

    private ResponseActionMapper actionMapper;
    private SoarPlaybookMapper playbookMapper;
    private SoarExecutionMapper executionMapper;
    private SoarNodeRunMapper nodeRunMapper;
    private SoarApprovalMapper approvalMapper;
    private PlaybookService service;
    private PlaybookEngine engine;
    private SoarRetentionService retentionService;
    private ActionSecretService actionSecrets;
    private DataScopeHelper dataScopeHelper;
    private SoarController controller;

    @BeforeEach
    void setUp() {
        actionMapper = mock(ResponseActionMapper.class);
        playbookMapper = mock(SoarPlaybookMapper.class);
        executionMapper = mock(SoarExecutionMapper.class);
        nodeRunMapper = mock(SoarNodeRunMapper.class);
        approvalMapper = mock(SoarApprovalMapper.class);
        service = mock(PlaybookService.class);
        engine = mock(PlaybookEngine.class);
        retentionService = mock(SoarRetentionService.class);
        CloudSecretCipher cipher = mock(CloudSecretCipher.class);
        when(cipher.encrypt(anyString())).thenAnswer(inv -> "gcm:" + inv.getArgument(0));
        when(cipher.decrypt(anyString())).thenAnswer(inv -> {
            String v = inv.getArgument(0);
            return v != null && v.startsWith("gcm:") ? v.substring(4) : v;
        });
        actionSecrets = new ActionSecretService(cipher);
        dataScopeHelper = mock(DataScopeHelper.class);
        controller = new SoarController(actionMapper, playbookMapper, executionMapper, nodeRunMapper,
                approvalMapper, service, engine, retentionService, actionSecrets, dataScopeHelper);
    }

    private static Authentication auth(String name) {
        Authentication a = mock(Authentication.class);
        when(a.getName()).thenReturn(name);
        return a;
    }

    private static ResponseAction validWebhook() {
        ResponseAction a = new ResponseAction();
        a.setActionName("通知安全群");
        a.setActionType("WEBHOOK");
        a.setUrl(" https://hooks.example.com/notify ");
        a.setBodyTemplate("{\"text\":\"${alertTitle}\"}");
        return a;
    }

    // ==================== 动作目录 ====================

    @Test
    void saveActionRejectsInvalidFields() {
        assertEquals(400, controller.saveAction(null).getCode());
        ResponseAction noName = validWebhook();
        noName.setActionName(" ");
        assertEquals(400, controller.saveAction(noName).getCode());
        ResponseAction longName = validWebhook();
        longName.setActionName("x".repeat(129));
        assertTrue(controller.saveAction(longName).getMessage().contains("128"));

        ResponseAction badType = validWebhook();
        badType.setActionType("SHELL");
        assertTrue(controller.saveAction(badType).getMessage().contains("动作类型"));
        ResponseAction badRisk = validWebhook();
        badRisk.setRiskLevel("CRITICAL");
        assertTrue(controller.saveAction(badRisk).getMessage().contains("riskLevel"));

        ResponseAction noUrl = validWebhook();
        noUrl.setActionType("BLOCK_IP");
        noUrl.setUrl("  ");
        assertTrue(controller.saveAction(noUrl).getMessage().contains("必须配置"));
        ResponseAction badScheme = validWebhook();
        badScheme.setUrl("file:///etc/passwd");
        assertTrue(controller.saveAction(badScheme).getMessage().contains("http/https"));
        // NOTIFY 可无 url
        ResponseAction notifyNoUrl = new ResponseAction();
        notifyNoUrl.setActionName("站内通知");
        notifyNoUrl.setActionType("notify");
        when(actionMapper.selectById(any())).thenReturn(null);
        assertEquals(200, controller.saveAction(notifyNoUrl).getCode());

        ResponseAction badMethod = validWebhook();
        badMethod.setMethod("DELETE");
        assertTrue(controller.saveAction(badMethod).getMessage().contains("POST/PUT/PATCH"));
        ResponseAction badTimeout = validWebhook();
        badTimeout.setTimeoutMs(50);
        assertTrue(controller.saveAction(badTimeout).getMessage().contains("100-30000"));
        ResponseAction badParams = validWebhook();
        badParams.setParamsJson("{not-json");
        assertThrows(IllegalArgumentException.class, () -> ActionDefCheck.parse(badParams.getParamsJson()));
        assertTrue(controller.saveAction(badParams).getMessage().contains("paramsJson")
                || controller.saveAction(badParams).getMessage().contains("JSON"));
        ResponseAction longBody = validWebhook();
        longBody.setBodyTemplate("x".repeat(10001));
        assertTrue(controller.saveAction(longBody).getMessage().contains("10000"));
        // 以上全部非法输入均未落库；仅前面合法的 NOTIFY 无 url 保存进入了 insert
        verify(actionMapper, times(1)).insert(any());
    }

    @Test
    void saveActionNormalizesAndPersists() {
        ResponseAction a = validWebhook();
        a.setActionType("block_ip");
        a.setMethod(" patch ");
        a.setRiskLevel("high");
        when(actionMapper.insert(any())).thenReturn(1);
        assertEquals(200, controller.saveAction(a).getCode());
        ArgumentCaptor<ResponseAction> cap = ArgumentCaptor.forClass(ResponseAction.class);
        verify(actionMapper).insert(cap.capture());
        ResponseAction saved = cap.getValue();
        assertEquals("BLOCK_IP", saved.getActionType());
        assertEquals("HIGH", saved.getRiskLevel());
        assertEquals("PATCH", saved.getMethod());
        assertEquals("https://hooks.example.com/notify", saved.getUrl(), "url 去空白");
        assertEquals("FIREWALL", saved.getTargetType());
        assertEquals(1, saved.getEnabled());
    }

    @Test
    void updateActionRejectsMissingRowAndPersistsPatch() {
        ResponseAction ghost = validWebhook();
        ghost.setId(404L);
        when(actionMapper.selectById(404L)).thenReturn(null);
        assertEquals(404, controller.saveAction(ghost).getCode());

        ResponseAction existing = validWebhook();
        existing.setId(7L);
        when(actionMapper.selectById(7L)).thenReturn(existing);
        ResponseAction upd = validWebhook();
        upd.setId(7L);
        upd.setEnabled(0);
        upd.setAuthToken("secret");
        upd.setHeadersJson("{\"X-Key\":\"k\"}");
        upd.setParamsJson("{\"ip\":\"1.2.3.4\"}");
        upd.setRemark("r");
        assertEquals(200, controller.saveAction(upd).getCode());
        ArgumentCaptor<ResponseAction> cap = ArgumentCaptor.forClass(ResponseAction.class);
        verify(actionMapper).updateById(cap.capture());
        assertEquals(7L, cap.getValue().getId());
        assertEquals(0, cap.getValue().getEnabled());
        assertEquals("gcm:secret", cap.getValue().getAuthToken(), "authToken 必须加密落库");
        assertEquals("{\"ip\":\"1.2.3.4\"}", cap.getValue().getParamsJson());
    }

    @Test
    void toggleAndDeleteActionCheckFlagsAndExistence() {
        assertEquals(400, controller.toggleAction(1L, null).getCode());
        assertEquals(400, controller.toggleAction(1L, 2).getCode());
        when(actionMapper.selectById(5L)).thenReturn(null);
        assertEquals(404, controller.toggleAction(5L, 1).getCode());
        assertEquals(404, controller.deleteAction(5L).getCode());

        when(actionMapper.selectById(6L)).thenReturn(validWebhook());
        assertEquals(200, controller.toggleAction(6L, 0).getCode());
        ArgumentCaptor<ResponseAction> cap = ArgumentCaptor.forClass(ResponseAction.class);
        verify(actionMapper).updateById(cap.capture());
        assertEquals(0, cap.getValue().getEnabled());

        assertEquals(200, controller.deleteAction(6L).getCode());
        verify(actionMapper).deleteById(6L);
    }

    @Test
    void listActionsAndPlaybooksReturnData() {
        when(actionMapper.selectAllOrderedByCreateDesc()).thenReturn(List.of(validWebhook()));
        assertEquals(1, controller.actions().getData().size());

        SoarPlaybook pb = new SoarPlaybook();
        pb.setId(3L);
        when(playbookMapper.selectAllOrdered()).thenReturn(List.of(pb));
        when(playbookMapper.selectById(3L)).thenReturn(pb);
        when(playbookMapper.selectById(4L)).thenReturn(null);
        assertEquals(1, controller.playbooks().getData().size());
        assertEquals(3L, controller.playbook(3L).getData().getId());
        assertEquals(404, controller.playbook(4L).getCode());
    }

    // ==================== 剧本管理 / 运行 ====================

    @Test
    void saveToggleDeletePlaybookMapServiceErrors() {
        SoarPlaybook in = new SoarPlaybook();
        when(service.save(eq(in), anyString())).thenThrow(new IllegalArgumentException("剧本编码已存在: x"));
        Result<SoarPlaybook> bad = controller.savePlaybook(in, auth("alice"));
        assertEquals(400, bad.getCode());
        assertEquals("剧本编码已存在: x", bad.getMessage());
        verify(service).save(in, "alice");

        // 未登录上下文：操作人回退 SYSTEM
        when(service.save(eq(in), eq("SYSTEM"))).thenReturn(in);
        assertEquals(200, controller.savePlaybook(in, null).getCode());

        assertEquals(400, controller.togglePlaybook(1L, 2, auth("alice")).getCode());
        when(service.toggle(1L, 1, "alice")).thenThrow(new IllegalArgumentException("剧本不存在"));
        assertEquals(400, controller.togglePlaybook(1L, 1, auth("alice")).getCode());

        doThrow(new IllegalArgumentException("剧本不存在")).when(service).delete(5L);
        assertEquals(404, controller.deletePlaybook(5L).getCode());

        when(service.run(eq(3L), eq(9L), eq(true), eq("alice")))
                .thenThrow(new IllegalArgumentException("剧本未启用"));
        Result<SoarExecution> runFail = controller.runPlaybook(3L, 9L, true, auth("alice"));
        assertEquals(400, runFail.getCode());
        assertEquals("剧本未启用", runFail.getMessage());

        SoarExecution exec = new SoarExecution();
        exec.setId(77L);
        when(service.run(3L, 9L, null, "alice")).thenReturn(exec);
        Result<SoarExecution> ok = controller.runPlaybook(3L, 9L, null, auth("alice"));
        assertEquals(200, ok.getCode());
        assertEquals(77L, ok.getData().getId());
    }

    // ==================== 执行记录 ====================

    @Test
    void executionsValidateFiltersAndClampPaging() {
        assertEquals(400, controller.executions(1, 20, "WHATEVER", null, null, null).getCode());
        assertEquals(400, controller.executions(1, 20, null, null, null, 3).getCode());

        when(executionMapper.countPage(null, "pb", null, null, (com.audit.security.DataScopeHelper.Scope) null)).thenReturn(0L);
        Result<PageResult<SoarExecution>> empty = controller.executions(1, 20, " ", " pb ", null, null);
        assertEquals(200, empty.getCode());
        assertEquals(0L, empty.getData().getTotal());
        assertTrue(empty.getData().getList().isEmpty());
        verify(executionMapper, never()).page(any(), any(), any(), any(), anyLong(), anyLong(), any());

        // page<1 归 1，size>200 夹到 200
        when(executionMapper.countPage("FAILED", null, 5L, 1, (com.audit.security.DataScopeHelper.Scope) null)).thenReturn(3L);
        when(executionMapper.page("FAILED", null, 5L, 1, 0L, 200L, (com.audit.security.DataScopeHelper.Scope) null)).thenReturn(List.of(new SoarExecution()));
        Result<PageResult<SoarExecution>> r = controller.executions(0, 9999, "FAILED", "", 5L, 1);
        assertEquals(1L, r.getData().getPage());
        assertEquals(200L, r.getData().getSize());
        assertEquals(3L, r.getData().getTotal());
        assertEquals(1, r.getData().getList().size());

        // 第二页偏移 = (page-1)*size
        when(executionMapper.countPage(null, null, null, null, (com.audit.security.DataScopeHelper.Scope) null)).thenReturn(10L);
        when(executionMapper.page(null, null, null, null, 20L, 20L, (com.audit.security.DataScopeHelper.Scope) null)).thenReturn(List.of());
        controller.executions(2, 20, null, null, null, null);
        verify(executionMapper).page(null, null, null, null, 20L, 20L, (com.audit.security.DataScopeHelper.Scope) null);
    }

    @Test
    void executionDetailAndCancel() {
        when(service.executionDetail(1L)).thenReturn(null);
        assertEquals(404, controller.executionDetail(1L).getCode());
        when(service.executionDetail(2L)).thenReturn(Map.of("execution", new SoarExecution()));
        assertEquals(200, controller.executionDetail(2L).getCode());

        when(engine.cancel(8L, "alice")).thenThrow(new IllegalArgumentException("执行已结束，无法取消"));
        assertEquals(400, controller.cancelExecution(8L, auth("alice")).getCode());
        SoarExecution cancelled = new SoarExecution();
        cancelled.setStatus(SoarExecution.STATUS_CANCELLED);
        when(engine.cancel(9L, "bob")).thenReturn(cancelled);
        Result<SoarExecution> r = controller.cancelExecution(9L, auth("bob"));
        assertEquals(200, r.getCode());
        assertEquals(SoarExecution.STATUS_CANCELLED, r.getData().getStatus());
    }

    @Test
    void exportExecutionsProducesUtf8BomCsvWithEscaping() {
        SoarExecution e1 = new SoarExecution();
        e1.setId(1001L);
        e1.setPlaybookCode("pb-brute");
        e1.setPlaybookName("封禁, \"高危\" 剧本");
        e1.setAlertId(55L);
        e1.setTriggerType("AUTO");
        e1.setStatus(SoarExecution.STATUS_FAILED);
        e1.setDryRun(1);
        e1.setOperator("alice");
        e1.setStartedAt(LocalDateTime.of(2026, 12, 20, 10, 0, 0));
        e1.setFinishedAt(LocalDateTime.of(2026, 12, 20, 10, 0, 5));
        e1.setDurationMs(5000L);
        e1.setErrorMsg("第一行\n第二行");
        SoarExecution e2 = new SoarExecution();
        e2.setId(1002L);
        e2.setStatus(SoarExecution.STATUS_SUCCEEDED);
        e2.setDryRun(0);
        when(executionMapper.page("FAILED", "pb-brute", null, 1, 0L, 5000L, (com.audit.security.DataScopeHelper.Scope) null)).thenReturn(List.of(e1, e2));

        ResponseEntity<byte[]> resp = controller.exportExecutions(" FAILED ", " pb-brute ", null, 1);
        assertEquals(200, resp.getStatusCode().value());
        assertTrue(resp.getHeaders().getFirst(HttpHeaders.CONTENT_DISPOSITION).contains("soar-executions.csv"));
        assertEquals("text/csv;charset=UTF-8", resp.getHeaders().getContentType().toString());

        byte[] body = resp.getBody();
        assertNotNull(body);
        assertTrue(body.length > 3);
        assertEquals((byte) 0xEF, body[0]);
        assertEquals((byte) 0xBB, body[1]);
        assertEquals((byte) 0xBF, body[2]);
        String csv = new String(body, StandardCharsets.UTF_8);
        assertEquals('\uFEFF', csv.charAt(0), "CSV 应以 UTF-8 BOM 开头，便于 Excel 识别中文");
        String[] lines = csv.substring(1).split("\n");
        assertEquals("执行ID,剧本编码,剧本名称,告警ID,触发方式,状态,演练,触发人,开始时间,结束时间,耗时ms,错误信息", lines[0]);
        assertTrue(lines[1].startsWith("1001,pb-brute,\"封禁, \"\"高危\"\" 剧本\",55,AUTO,FAILED,是,alice,"
                + "2026-12-20 10:00:00,2026-12-20 10:00:05,5000,第一行 第二行"), "实际: " + lines[1]);
        assertEquals("1002,,,,,SUCCEEDED,否,,,,,", lines[2]);

        // 空参数：透传 null 过滤
        when(executionMapper.page(null, null, null, null, 0L, 5000L, (com.audit.security.DataScopeHelper.Scope) null)).thenReturn(null);
        String onlyHeader = new String(controller.exportExecutions("", " ", null, null).getBody(), StandardCharsets.UTF_8);
        assertEquals(1, onlyHeader.substring(1).split("\n").length);
    }

    // ==================== 审批 ====================

    @Test
    @SuppressWarnings("unchecked")
    void approvalsValidateAndPage() {
        assertEquals(400, controller.approvals(1, 20, "BAD", null).getCode());
        when(approvalMapper.countPage("PENDING", null, (com.audit.security.DataScopeHelper.Scope) null)).thenReturn(0L);
        Result<PageResult<SoarApproval>> empty = controller.approvals(1, 20, "PENDING", null);
        assertEquals(0L, empty.getData().getTotal());
        verify(approvalMapper, never()).page(any(), any(), anyLong(), anyLong(), any());

        when(approvalMapper.countPage(null, 9L, (com.audit.security.DataScopeHelper.Scope) null)).thenReturn(2L);
        when(approvalMapper.page(null, 9L, 0L, 10L, (com.audit.security.DataScopeHelper.Scope) null)).thenReturn(List.of(new SoarApproval(), new SoarApproval()));
        Result<PageResult<SoarApproval>> r = controller.approvals(-3, 10, null, 9L);
        assertEquals(1L, r.getData().getPage());
        assertEquals(2, r.getData().getList().size());
    }

    @Test
    void decideParsesBodyAndMapsErrors() {
        assertEquals(400, controller.decide(1L, null, auth("bob")).getCode());
        assertEquals(400, controller.decide(1L, Map.of(), auth("bob")).getCode());
        assertTrue(controller.decide(1L, Map.of("remark", "x"), auth("bob")).getMessage().contains("approve"));

        SoarApproval approved = new SoarApproval();
        approved.setStatus(SoarApproval.STATUS_APPROVED);
        when(engine.decide(1L, true, "同意执行", "bob")).thenReturn(approved);
        Result<SoarApproval> ok = controller.decide(1L, Map.of("approve", true, "remark", "同意执行"), auth("bob"));
        assertEquals(200, ok.getCode());
        assertEquals(SoarApproval.STATUS_APPROVED, ok.getData().getStatus());

        // 字符串形式的 "false" 也按驳回处理
        SoarApproval rejected = new SoarApproval();
        rejected.setStatus(SoarApproval.STATUS_REJECTED);
        when(engine.decide(2L, false, null, "SYSTEM")).thenReturn(rejected);
        Result<SoarApproval> s = controller.decide(2L, Map.of("approve", "false"), null);
        assertEquals(200, s.getCode());
        verify(engine).decide(2L, false, null, "SYSTEM");

        // 非 true 的任意值按驳回；引擎抛 IAE → 400
        when(engine.decide(3L, false, "no", "bob")).thenThrow(new IllegalArgumentException("审批人不能与发起人相同（职责分离）"));
        Result<SoarApproval> bad = controller.decide(3L, Map.of("approve", 0, "remark", "no"), auth("bob"));
        assertEquals(400, bad.getCode());
        assertTrue(bad.getMessage().contains("职责分离"));
    }

    @Test
    void exportApprovalsProducesUtf8BomCsv() {
        SoarApproval a = new SoarApproval();
        a.setId(501L);
        a.setExecutionId(88L);
        a.setPlaybookCode("pb-brute");
        a.setNodeKey("block");
        a.setActionName("封禁源IP");
        a.setTarget("203.0.113.9");
        a.setRiskLevel("HIGH");
        a.setStatus(SoarApproval.STATUS_APPROVED);
        a.setRequestedBy("SYSTEM");
        a.setCreateTime(LocalDateTime.of(2026, 12, 20, 11, 0, 0));
        a.setDecidedBy("bob");
        a.setDecideRemark("同意, 已核实");
        a.setDecideTime(LocalDateTime.of(2026, 12, 20, 11, 1, 30));
        a.setExpireTime(LocalDateTime.of(2026, 12, 21, 11, 0, 0));
        when(approvalMapper.page("APPROVED", 88L, 0L, 5000L, (com.audit.security.DataScopeHelper.Scope) null)).thenReturn(List.of(a));

        ResponseEntity<byte[]> resp = controller.exportApprovals(" APPROVED ", 88L);
        assertEquals("text/csv;charset=UTF-8", resp.getHeaders().getContentType().toString());
        assertTrue(resp.getHeaders().getFirst(HttpHeaders.CONTENT_DISPOSITION).contains("soar-approvals.csv"));
        byte[] body = resp.getBody();
        assertEquals((byte) 0xEF, body[0]);
        String csv = new String(body, StandardCharsets.UTF_8);
        assertEquals('\uFEFF', csv.charAt(0));
        String[] lines = csv.substring(1).split("\n");
        assertEquals("审批ID,执行ID,剧本编码,节点,动作名称,操作对象,风险级别,状态,申请人,申请时间,审批人,审批意见,审批时间,过期时间", lines[0]);
        assertEquals("501,88,pb-brute,block,封禁源IP,203.0.113.9,HIGH,APPROVED,SYSTEM,2026-12-20 11:00:00,"
                + "bob,\"同意, 已核实\",2026-12-20 11:01:30,2026-12-21 11:00:00", lines[1]);

        when(approvalMapper.page(null, null, 0L, 5000L, (com.audit.security.DataScopeHelper.Scope) null)).thenReturn(List.of());
        String head = new String(controller.exportApprovals(null, null).getBody(), StandardCharsets.UTF_8);
        assertEquals(1, head.substring(1).split("\n").length);
    }

    @Test
    void summaryDelegatesToService() {
        when(service.statistics(7)).thenReturn(Map.of("days", 7, "total", 2L));
        Result<Map<String, Object>> r = controller.summary(7);
        assertEquals(200, r.getCode());
        assertEquals(7, r.getData().get("days"));
        assertEquals(2L, r.getData().get("total"));
    }

    /** 仅用于断言非法 paramsJson 确认会抛 IllegalArgumentException（与 ActionDef.parseParams 契约一致） */
    private static final class ActionDefCheck {
        static Object parse(String json) {
            return com.audit.soar.action.ActionDef.parseParams(json);
        }
    }

    // ==================== 过期清理 ====================

    @Test
    void cleanupExecutionsDelegatesToRetentionService() {
        when(retentionService.cleanup()).thenReturn(7);
        when(retentionService.retentionDays()).thenReturn(180);

        Result<Map<String, Object>> res = controller.cleanupExecutions();

        assertEquals(200, res.getCode());
        assertEquals(7, res.getData().get("cleaned"));
        assertEquals(180, res.getData().get("retentionDays"));
        verify(retentionService).cleanup();
    }

    @Test
    void cleanupExecutionsReturnsZeroWhenNothingExpired() {
        when(retentionService.cleanup()).thenReturn(0);
        when(retentionService.retentionDays()).thenReturn(30);

        Result<Map<String, Object>> res = controller.cleanupExecutions();

        assertEquals(200, res.getCode());
        assertEquals(0, res.getData().get("cleaned"));
        assertEquals(30, res.getData().get("retentionDays"));
    }

    // ==================== V1 脱敏 / V2 CSV 注入 / G4 数据范围 ====================

    @Test
    void csvExportNeutralizesFormulaInjection() {
        SoarApproval a = new SoarApproval();
        a.setId(1L);
        a.setExecutionId(2L);
        a.setDecideRemark("=cmd|' /C calc'!A0");
        a.setActionName("+1+1");
        when(approvalMapper.page(null, null, 0L, 5000L, (com.audit.security.DataScopeHelper.Scope) null))
                .thenReturn(List.of(a));
        String csv = new String(controller.exportApprovals(null, null).getBody(), StandardCharsets.UTF_8);
        String line = csv.substring(1).split("\n")[1];
        assertTrue(line.contains("\'=cmd") || line.contains("'=cmd"), "公式应前置单引号: " + line);
        assertTrue(line.contains("'+1+1"), "以 + 开头的动作名应前置单引号: " + line);
        assertFalse(line.contains(",=cmd"), "不得出现裸 = 开头的单元格");
    }

    @Test
    void actionsListMasksSecretTokenAndHeaders() {
        ResponseAction a = new ResponseAction();
        a.setId(1L);
        a.setActionName("封禁");
        a.setAuthToken("gcm:real-secret");
        a.setHeadersJson("gcm:{\"Authorization\":\"Bearer abc\",\"X-Tenant\":\"audit\"}");
        when(actionMapper.selectAllOrderedByCreateDesc()).thenReturn(List.of(a));

        Result<List<ResponseAction>> r = controller.actions();
        ResponseAction v = r.getData().get(0);
        assertEquals("******", v.getAuthToken(), "authToken 必须脱敏返回");
        assertFalse(v.getHeadersJson().contains("abc"), "headersJson 中的密钥不得回传");
        assertTrue(v.getHeadersJson().contains("******"));
        assertTrue(v.getHeadersJson().contains("X-Tenant"), "非敏感头保留");
    }

    @Test
    void executionDetailRespectsDataScope() {
        SoarExecution e = new SoarExecution();
        e.setId(9L);
        e.setOperator("alice");
        when(service.executionDetail(9L)).thenReturn(Map.of("execution", e));

        when(dataScopeHelper.current()).thenReturn(new com.audit.security.DataScopeHelper.Scope("SELF", "bob", null, false));
        assertEquals(404, controller.executionDetail(9L).getCode(), "SELF 用户不得查看他人执行");
        when(dataScopeHelper.current()).thenReturn(new com.audit.security.DataScopeHelper.Scope("SELF", "alice", null, false));
        assertEquals(200, controller.executionDetail(9L).getCode());
        when(dataScopeHelper.current()).thenReturn(new com.audit.security.DataScopeHelper.Scope("NODE", "alice", "N1", false));
        assertEquals(404, controller.executionDetail(9L).getCode(), "NODE 无归属列默认拒绝");
        when(dataScopeHelper.current()).thenReturn(null);
        assertEquals(200, controller.executionDetail(9L).getCode(), "ALL 不过滤");
    }

}
