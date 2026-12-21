package com.audit.soar;

import com.audit.common.PageResult;
import com.audit.common.Result;
import com.audit.entity.*;
import com.audit.mapper.*;
import com.audit.soar.action.ActionDef;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

/**
 * R4 SOAR 剧本编排：动作目录 / 剧本管理 / 执行与轨迹 / 人工审批 / CSV 导出 / 概览。
 */
@Tag(name = "SOAR 剧本编排", description = "Playbook DAG 编排、动作目录、人工审批、演练模式与执行轨迹")
@RestController
@RequestMapping("/soar")
@RequiredArgsConstructor
public class SoarController {

    private static final long MAX_PAGE = 200;
    private static final Set<String> METHODS = Set.of("POST", "PUT", "PATCH");
    private static final Map<String, String> ACTION_TYPE_TARGET = Map.of(
            "WEBHOOK", "WEBHOOK",
            "BLOCK_IP", "FIREWALL",
            "DISABLE_ACCOUNT", "OTHER",
            "ISOLATE_HOST", "EDR",
            "NOTIFY", "OTHER",
            "CREATE_TICKET", "OTHER");
    private static final Set<String> EXEC_STATUSES = Set.of(
            SoarExecution.STATUS_RUNNING, SoarExecution.STATUS_WAITING, SoarExecution.STATUS_WAITING_APPROVAL,
            SoarExecution.STATUS_SUCCEEDED, SoarExecution.STATUS_FAILED, SoarExecution.STATUS_CANCELLED);
    private static final Set<String> APPROVAL_STATUSES = Set.of(
            SoarApproval.STATUS_PENDING, SoarApproval.STATUS_APPROVED, SoarApproval.STATUS_REJECTED,
            SoarApproval.STATUS_EXPIRED, SoarApproval.STATUS_CANCELLED);
    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private static final String RO_READ = "hasAnyRole('ADMIN','SEC_ADMIN','AUDITOR','AUDIT_ADMIN')";
    private static final String RO_WRITE = "hasAnyRole('ADMIN','SEC_ADMIN')";

    private final ResponseActionMapper actionMapper;
    private final SoarPlaybookMapper playbookMapper;
    private final SoarExecutionMapper executionMapper;
    private final SoarNodeRunMapper nodeRunMapper;
    private final SoarApprovalMapper approvalMapper;
    private final PlaybookService playbookService;
    private final PlaybookEngine engine;
    private final SoarRetentionService retentionService;

    // ==================== 动作目录 ====================

    @Operation(summary = "动作目录列表")
    @PreAuthorize(RO_READ)
    @GetMapping("/actions")
    public Result<List<ResponseAction>> actions() {
        return Result.ok(actionMapper.selectAllOrderedByCreateDesc());
    }

    @Operation(summary = "保存动作目录（新增或修改）")
    @PreAuthorize(RO_WRITE)
    @PostMapping("/actions/save")
    public Result<ResponseAction> saveAction(@RequestBody ResponseAction a) {
        if (a == null || a.getActionName() == null || a.getActionName().isBlank()) {
            return Result.fail(400, "动作名称不能为空");
        }
        if (a.getActionName().length() > 128) {
            return Result.fail(400, "动作名称不超过 128 字符");
        }
        String type = a.getActionType() == null || a.getActionType().isBlank()
                ? "WEBHOOK" : a.getActionType().trim().toUpperCase();
        if (!ActionDef.KNOWN_TYPES.contains(type)) {
            return Result.fail(400, "动作类型仅支持 " + ActionDef.KNOWN_TYPES);
        }
        String risk;
        try {
            risk = PlaybookService.normalizeRisk(a.getRiskLevel());
        } catch (IllegalArgumentException e) {
            return Result.fail(400, e.getMessage());
        }
        boolean urlRequired = Set.of("WEBHOOK", "BLOCK_IP", "DISABLE_ACCOUNT").contains(type);
        String url = a.getUrl() == null ? null : a.getUrl().trim();
        if ((urlRequired && (url == null || url.isBlank())) || (url != null && !url.isBlank() && !url.matches("https?://.*"))) {
            return Result.fail(400, urlRequired ? "该动作类型必须配置 http/https 接口地址" : "URL 仅允许 http/https");
        }
        String method = a.getMethod() == null || a.getMethod().isBlank() ? "POST" : a.getMethod().trim().toUpperCase();
        if (!METHODS.contains(method)) {
            return Result.fail(400, "HTTP 方法仅支持 POST/PUT/PATCH");
        }
        if (a.getTimeoutMs() != null && (a.getTimeoutMs() < 100 || a.getTimeoutMs() > 30000)) {
            return Result.fail(400, "timeoutMs 必须在 100-30000 之间");
        }
        if (a.getParamsJson() != null && !a.getParamsJson().isBlank()) {
            try {
                ActionDef.parseParams(a.getParamsJson());
            } catch (IllegalArgumentException e) {
                return Result.fail(400, e.getMessage());
            }
        }
        if (a.getBodyTemplate() != null && a.getBodyTemplate().length() > 10000) {
            return Result.fail(400, "请求体模板不超过 10000 字符");
        }
        a.setActionType(type);
        a.setRiskLevel(risk);
        a.setMethod(method);
        a.setUrl(url == null || url.isBlank() ? null : url);
        if (a.getTargetType() == null || a.getTargetType().isBlank()) {
            a.setTargetType(ACTION_TYPE_TARGET.getOrDefault(type, "OTHER"));
        }
        if (a.getId() == null) {
            a.setEnabled(a.getEnabled() == null ? 1 : (a.getEnabled() == 0 ? 0 : 1));
            actionMapper.insert(a);
        } else {
            if (actionMapper.selectById(a.getId()) == null) {
                return Result.fail(404, "动作不存在");
            }
            ResponseAction u = new ResponseAction();
            u.setId(a.getId());
            u.setActionName(a.getActionName());
            u.setActionType(type);
            u.setRiskLevel(risk);
            u.setTargetType(a.getTargetType());
            u.setUrl(a.getUrl());
            u.setMethod(method);
            u.setHeadersJson(a.getHeadersJson());
            u.setBodyTemplate(a.getBodyTemplate());
            u.setAuthToken(a.getAuthToken());
            u.setTimeoutMs(a.getTimeoutMs());
            u.setParamsJson(a.getParamsJson());
            u.setRemark(a.getRemark());
            u.setEnabled(a.getEnabled());
            actionMapper.updateById(u);
        }
        return Result.ok(actionMapper.selectById(a.getId()));
    }

    @Operation(summary = "启停动作")
    @PreAuthorize(RO_WRITE)
    @PutMapping("/actions/{id}/toggle")
    public Result<Void> toggleAction(@PathVariable Long id, @RequestParam Integer enabled) {
        if (enabled == null || (enabled != 0 && enabled != 1)) {
            return Result.fail(400, "enabled 仅允许 0 或 1");
        }
        if (actionMapper.selectById(id) == null) {
            return Result.fail(404, "动作不存在");
        }
        ResponseAction u = new ResponseAction();
        u.setId(id);
        u.setEnabled(enabled);
        actionMapper.updateById(u);
        return Result.ok();
    }

    @Operation(summary = "删除动作（逻辑删除，已被剧本引用的动作请先调整剧本）")
    @PreAuthorize(RO_WRITE)
    @DeleteMapping("/actions/{id}")
    public Result<Void> deleteAction(@PathVariable Long id) {
        if (actionMapper.selectById(id) == null) {
            return Result.fail(404, "动作不存在");
        }
        actionMapper.deleteById(id);
        return Result.ok();
    }

    // ==================== 剧本管理 ====================

    @Operation(summary = "剧本列表")
    @PreAuthorize(RO_READ)
    @GetMapping("/playbooks")
    public Result<List<SoarPlaybook>> playbooks() {
        return Result.ok(playbookMapper.selectAllOrdered());
    }

    @Operation(summary = "剧本详情")
    @PreAuthorize(RO_READ)
    @GetMapping("/playbooks/{id}")
    public Result<SoarPlaybook> playbook(@PathVariable Long id) {
        SoarPlaybook pb = playbookMapper.selectById(id);
        return pb == null ? Result.fail(404, "剧本不存在") : Result.ok(pb);
    }

    @Operation(summary = "保存剧本（校验 DAG，版本 +1）")
    @PreAuthorize(RO_WRITE)
    @PostMapping("/playbooks/save")
    public Result<SoarPlaybook> savePlaybook(@RequestBody SoarPlaybook in, Authentication auth) {
        try {
            return Result.ok(playbookService.save(in, actor(auth)));
        } catch (IllegalArgumentException e) {
            return Result.fail(400, e.getMessage());
        }
    }

    @Operation(summary = "启停剧本")
    @PreAuthorize(RO_WRITE)
    @PutMapping("/playbooks/{id}/toggle")
    public Result<SoarPlaybook> togglePlaybook(@PathVariable Long id, @RequestParam Integer enabled, Authentication auth) {
        if (enabled == null || (enabled != 0 && enabled != 1)) {
            return Result.fail(400, "enabled 仅允许 0 或 1");
        }
        try {
            return Result.ok(playbookService.toggle(id, enabled, actor(auth)));
        } catch (IllegalArgumentException e) {
            return Result.fail(400, e.getMessage());
        }
    }

    @Operation(summary = "删除剧本（逻辑删除）")
    @PreAuthorize(RO_WRITE)
    @DeleteMapping("/playbooks/{id}")
    public Result<Void> deletePlaybook(@PathVariable Long id) {
        try {
            playbookService.delete(id);
            return Result.ok();
        } catch (IllegalArgumentException e) {
            return Result.fail(404, e.getMessage());
        }
    }

    @Operation(summary = "手动运行剧本（异步执行，结果见执行轨迹）")
    @PreAuthorize(RO_WRITE)
    @PostMapping("/playbooks/{id}/run")
    public Result<SoarExecution> runPlaybook(@PathVariable Long id,
                                             @RequestParam Long alertId,
                                             @RequestParam(required = false) Boolean dryRun,
                                             Authentication auth) {
        try {
            return Result.ok(playbookService.run(id, alertId, dryRun, actor(auth)));
        } catch (IllegalArgumentException e) {
            return Result.fail(400, e.getMessage());
        }
    }

    // ==================== 执行记录 ====================

    @Operation(summary = "执行记录分页")
    @PreAuthorize(RO_READ)
    @GetMapping("/executions")
    public Result<PageResult<SoarExecution>> executions(@RequestParam(defaultValue = "1") long page,
                                                        @RequestParam(defaultValue = "20") long size,
                                                        @RequestParam(required = false) String status,
                                                        @RequestParam(required = false) String playbookCode,
                                                        @RequestParam(required = false) Long alertId,
                                                        @RequestParam(required = false) Integer dryRun) {
        if (status != null && !status.isBlank() && !EXEC_STATUSES.contains(status)) {
            return Result.fail(400, "状态非法");
        }
        if (dryRun != null && dryRun != 0 && dryRun != 1) {
            return Result.fail(400, "dryRun 仅允许 0 或 1");
        }
        long safePage = Math.max(1, page);
        long safeSize = Math.max(1, Math.min(size, MAX_PAGE));
        String st = status == null || status.isBlank() ? null : status;
        String code = playbookCode == null || playbookCode.isBlank() ? null : playbookCode.trim();
        long total = executionMapper.countPage(st, code, alertId, dryRun);
        List<SoarExecution> list = total == 0 ? List.of()
                : executionMapper.page(st, code, alertId, dryRun, (safePage - 1) * safeSize, safeSize);
        return Result.ok(PageResult.of(list, total, safePage, safeSize));
    }

    @Operation(summary = "执行详情（含节点轨迹与审批记录）")
    @PreAuthorize(RO_READ)
    @GetMapping("/executions/{id}")
    public Result<Map<String, Object>> executionDetail(@PathVariable Long id) {
        Map<String, Object> detail = playbookService.executionDetail(id);
        return detail == null ? Result.fail(404, "执行记录不存在") : Result.ok(detail);
    }

    @Operation(summary = "取消执行")
    @PreAuthorize(RO_WRITE)
    @PostMapping("/executions/{id}/cancel")
    public Result<SoarExecution> cancelExecution(@PathVariable Long id, Authentication auth) {
        try {
            return Result.ok(engine.cancel(id, actor(auth)));
        } catch (IllegalArgumentException e) {
            return Result.fail(400, e.getMessage());
        }
    }

    @Operation(summary = "手动清理过期执行记录（按 audit.soar.retention-days 保留终态执行并级联删除轨迹与审批）")
    @PreAuthorize(RO_WRITE)
    @PostMapping("/executions/cleanup")
    public Result<Map<String, Object>> cleanupExecutions() {
        int cleaned = retentionService.cleanup();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("cleaned", cleaned);
        out.put("retentionDays", retentionService.retentionDays());
        return Result.ok(out);
    }

    @Operation(summary = "导出执行记录 CSV")
    @PreAuthorize(RO_READ)
    @GetMapping("/executions/export")
    public ResponseEntity<byte[]> exportExecutions(@RequestParam(required = false) String status,
                                                   @RequestParam(required = false) String playbookCode,
                                                   @RequestParam(required = false) Long alertId,
                                                   @RequestParam(required = false) Integer dryRun) {
        String st = status == null || status.isBlank() ? null : status.trim();
        String code = playbookCode == null || playbookCode.isBlank() ? null : playbookCode.trim();
        List<SoarExecution> list = executionMapper.page(st, code, alertId, dryRun, 0, 5000);
        StringBuilder sb = new StringBuilder("\uFEFF");
        sb.append("执行ID,剧本编码,剧本名称,告警ID,触发方式,状态,演练,触发人,开始时间,结束时间,耗时ms,错误信息\n");
        if (list != null) {
            for (SoarExecution e : list) {
                sb.append(csv(e.getId())).append(',').append(csv(e.getPlaybookCode())).append(',')
                        .append(csv(e.getPlaybookName())).append(',').append(csv(e.getAlertId())).append(',')
                        .append(csv(e.getTriggerType())).append(',').append(csv(e.getStatus())).append(',')
                        .append(dryRunText(e.getDryRun())).append(',').append(csv(e.getOperator())).append(',')
                        .append(csv(fmt(e.getStartedAt()))).append(',').append(csv(fmt(e.getFinishedAt()))).append(',')
                        .append(csv(e.getDurationMs())).append(',').append(csv(e.getErrorMsg())).append('\n');
            }
        }
        return csvResponse(sb.toString(), "soar-executions.csv");
    }

    // ==================== 审批 ====================

    @Operation(summary = "审批记录分页")
    @PreAuthorize(RO_READ)
    @GetMapping("/approvals")
    public Result<PageResult<SoarApproval>> approvals(@RequestParam(defaultValue = "1") long page,
                                                      @RequestParam(defaultValue = "20") long size,
                                                      @RequestParam(required = false) String status,
                                                      @RequestParam(required = false) Long executionId) {
        if (status != null && !status.isBlank() && !APPROVAL_STATUSES.contains(status)) {
            return Result.fail(400, "审批状态非法");
        }
        long safePage = Math.max(1, page);
        long safeSize = Math.max(1, Math.min(size, MAX_PAGE));
        String st = status == null || status.isBlank() ? null : status;
        long total = approvalMapper.countPage(st, executionId);
        List<SoarApproval> list = total == 0 ? List.of()
                : approvalMapper.page(st, executionId, (safePage - 1) * safeSize, safeSize);
        return Result.ok(PageResult.of(list, total, safePage, safeSize));
    }

    @Operation(summary = "审批决定（通过/驳回）")
    @PreAuthorize(RO_WRITE)
    @PostMapping("/approvals/{id}/decide")
    public Result<SoarApproval> decide(@PathVariable Long id, @RequestBody Map<String, Object> body, Authentication auth) {
        Object v = body == null ? null : body.get("approve");
        boolean approve = Boolean.TRUE.equals(v) || "true".equalsIgnoreCase(String.valueOf(v));
        if (v == null) {
            return Result.fail(400, "缺少 approve（true/false）");
        }
        String remark = body.get("remark") == null ? null : String.valueOf(body.get("remark"));
        try {
            return Result.ok(engine.decide(id, approve, remark, actor(auth)));
        } catch (IllegalArgumentException e) {
            return Result.fail(400, e.getMessage());
        }
    }

    @Operation(summary = "导出审批记录 CSV")
    @PreAuthorize(RO_READ)
    @GetMapping("/approvals/export")
    public ResponseEntity<byte[]> exportApprovals(@RequestParam(required = false) String status,
                                                  @RequestParam(required = false) Long executionId) {
        String st = status == null || status.isBlank() ? null : status.trim();
        List<SoarApproval> list = approvalMapper.page(st, executionId, 0, 5000);
        StringBuilder sb = new StringBuilder("\uFEFF");
        sb.append("审批ID,执行ID,剧本编码,节点,动作名称,操作对象,风险级别,状态,申请人,申请时间,审批人,审批意见,审批时间,过期时间\n");
        if (list != null) {
            for (SoarApproval a : list) {
                sb.append(csv(a.getId())).append(',').append(csv(a.getExecutionId())).append(',')
                        .append(csv(a.getPlaybookCode())).append(',').append(csv(a.getNodeKey())).append(',')
                        .append(csv(a.getActionName())).append(',').append(csv(a.getTarget())).append(',')
                        .append(csv(a.getRiskLevel())).append(',').append(csv(a.getStatus())).append(',')
                        .append(csv(a.getRequestedBy())).append(',').append(csv(fmt(a.getCreateTime()))).append(',')
                        .append(csv(a.getDecidedBy())).append(',').append(csv(a.getDecideRemark())).append(',')
                        .append(csv(fmt(a.getDecideTime()))).append(',').append(csv(fmt(a.getExpireTime()))).append('\n');
            }
        }
        return csvResponse(sb.toString(), "soar-approvals.csv");
    }

    // ==================== 概览 ====================

    @Operation(summary = "SOAR 概览统计")
    @PreAuthorize(RO_READ)
    @GetMapping("/summary")
    public Result<Map<String, Object>> summary(@RequestParam(required = false) Integer days) {
        return Result.ok(playbookService.statistics(days));
    }

    // ==================== 工具 ====================

    private static String actor(Authentication auth) {
        return auth == null || auth.getName() == null || auth.getName().isBlank() ? "SYSTEM" : auth.getName();
    }

    private static String fmt(LocalDateTime t) {
        return t == null ? "" : TS.format(t);
    }

    private static String dryRunText(Integer dry) {
        return dry != null && dry == 1 ? "是" : "否";
    }

    private static String csv(Object v) {
        if (v == null) {
            return "";
        }
        String s = String.valueOf(v).replace("\r", " ").replace("\n", " ");
        if (s.contains(",") || s.contains("\"")) {
            return "\"" + s.replace("\"", "\"\"") + "\"";
        }
        return s;
    }

    private static ResponseEntity<byte[]> csvResponse(String content, String filename) {
        return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + filename + "\"")
                .contentType(MediaType.parseMediaType("text/csv;charset=UTF-8"))
                .body(content.getBytes(StandardCharsets.UTF_8));
    }
}
