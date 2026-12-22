package com.audit.analyze.response;

import com.audit.common.PageResult;
import com.audit.common.Result;
import com.audit.entity.ResponseAction;
import com.audit.entity.ResponseExecution;
import com.audit.entity.ResponseRule;
import com.audit.soar.action.ActionSecretService;
import com.audit.mapper.ResponseActionMapper;
import com.audit.mapper.ResponseExecutionMapper;
import com.audit.mapper.ResponseRuleMapper;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 响应联动控制器：动作 / 策略 / 执行记录 / 手动触发
 */
@Tag(name = "响应联动", description = "防火墙、EDR 等安全设备 API 自动处置与执行留痕")
@RestController
@RequestMapping("/response")
@RequiredArgsConstructor
public class ResponseController {

    private static final long MAX_PAGE = 200;
    private static final Set<String> TARGETS = Set.of("FIREWALL", "EDR", "WEBHOOK", "OTHER");
    private static final Set<String> METHODS = Set.of("POST", "PUT");

    private final ResponseActionMapper actionMapper;
    private final ResponseRuleMapper ruleMapper;
    private final ResponseExecutionMapper executionMapper;
    private final ResponseOrchestrator orchestrator;
    private final ActionSecretService actionSecrets;

    // ============ 动作 ============

    @Operation(summary = "查询联动动作（令牌与敏感请求头脱敏）")
    @PreAuthorize("hasRole('ADMIN')")
    @GetMapping("/actions")
    public Result<java.util.List<ResponseAction>> actions() {
        java.util.List<ResponseAction> list = actionMapper.selectAllOrderedByCreateDesc();
        if (list != null) {
            for (ResponseAction a : list) {
                actionSecrets.maskInPlace(a);
            }
        }
        return Result.ok(list);
    }

    @Operation(summary = "保存联动动作")
    @PreAuthorize("hasRole('ADMIN')")
    @PostMapping("/actions/save")
    public Result<Void> saveAction(@RequestBody ResponseAction a) {
        if (a.getActionName() == null || a.getActionName().isBlank()) return Result.fail(400, "动作名称不能为空");
        if (!TARGETS.contains(a.getTargetType())) return Result.fail(400, "目标类型仅支持 FIREWALL/EDR/WEBHOOK/OTHER");
        if (a.getMethod() != null && !METHODS.contains(a.getMethod().toUpperCase())) return Result.fail(400, "HTTP 方法仅支持 POST/PUT");
        if (a.getUrl() != null && !a.getUrl().matches("https?://.*")) return Result.fail(400, "URL 仅允许 http/https");
        try {
            if (a.getId() == null) {
                a.setEnabled(1);
                a.setAuthToken(a.getAuthToken() == null || a.getAuthToken().isBlank()
                        ? a.getAuthToken() : actionSecrets.tokenForSave(null, a.getAuthToken()));
                a.setHeadersJson(a.getHeadersJson() == null || a.getHeadersJson().isBlank()
                        ? a.getHeadersJson() : actionSecrets.headersForSave(null, a.getHeadersJson()));
                actionMapper.insert(a);
            } else {
                ResponseAction old = actionMapper.selectById(a.getId());
                if (old == null) return Result.fail(404, "动作不存在");
                ResponseAction u = new ResponseAction();
                u.setId(a.getId());
                u.setActionName(a.getActionName());
                u.setTargetType(a.getTargetType());
                u.setUrl(a.getUrl());
                u.setMethod(a.getMethod());
                u.setHeadersJson(actionSecrets.headersForSave(old.getHeadersJson(), a.getHeadersJson()));
                u.setBodyTemplate(a.getBodyTemplate());
                u.setAuthToken(actionSecrets.tokenForSave(old.getAuthToken(), a.getAuthToken()));
                u.setTimeoutMs(a.getTimeoutMs());
                u.setRemark(a.getRemark());
                actionMapper.updateById(u);
            }
        } catch (IllegalStateException e) {
            return Result.fail(500, "动作密钥加密失败，请检查服务端加密密钥配置");
        }
        return Result.ok();
    }

    @Operation(summary = "启停联动动作")
    @PreAuthorize("hasRole('ADMIN')")
    @PutMapping("/actions/toggle/{id}")
    public Result<Void> toggleAction(@PathVariable Long id, @RequestParam Integer enabled) {
        if (enabled == null || (enabled != 0 && enabled != 1)) return Result.fail(400, "enabled 仅允许 0 或 1");
        if (actionMapper.selectById(id) == null) return Result.fail(404, "动作不存在");
        ResponseAction u = new ResponseAction();
        u.setId(id);
        u.setEnabled(enabled);
        actionMapper.updateById(u);
        return Result.ok();
    }

    @Operation(summary = "动作连通性测试")
    @PreAuthorize("hasRole('ADMIN')")
    @PostMapping("/actions/test/{id}")
    public Result<ResponseExecution> testAction(@PathVariable Long id) {
        try { return Result.ok(orchestrator.test(id)); }
        catch (IllegalArgumentException e) { return Result.fail(404, e.getMessage()); }
    }

    // ============ 策略 ============

    @Operation(summary = "查询联动策略")
    @PreAuthorize("hasRole('ADMIN')")
    @GetMapping("/rules")
    public Result<java.util.List<ResponseRule>> rules() {
        return Result.ok(ruleMapper.selectAllOrderedByCreateDesc());
    }

    @Operation(summary = "保存联动策略")
    @PreAuthorize("hasRole('ADMIN')")
    @PostMapping("/rules/save")
    public Result<Void> saveRule(@RequestBody ResponseRule r) {
        if (r.getRuleName() == null || r.getRuleName().isBlank()) return Result.fail(400, "策略名称不能为空");
        if (r.getMinLevel() == null || r.getMinLevel() < 1 || r.getMinLevel() > 5) return Result.fail(400, "最低等级必须为 1-5");
        if (r.getDelaySeconds() != null && (r.getDelaySeconds() < 0 || r.getDelaySeconds() > 60)) return Result.fail(400, "延迟必须为 0-60 秒");
        if (r.getId() == null) {
            r.setEnabled(1);
            ruleMapper.insert(r);
        } else {
            if (ruleMapper.selectById(r.getId()) == null) return Result.fail(404, "策略不存在");
            ResponseRule u = new ResponseRule();
            u.setId(r.getId());
            u.setRuleName(r.getRuleName());
            u.setMinLevel(r.getMinLevel());
            u.setAlertType(r.getAlertType());
            u.setActionIds(r.getActionIds());
            u.setAutoExecute(r.getAutoExecute());
            u.setDelaySeconds(r.getDelaySeconds());
            u.setRemark(r.getRemark());
            ruleMapper.updateById(u);
        }
        return Result.ok();
    }

    @Operation(summary = "启停联动策略")
    @PreAuthorize("hasRole('ADMIN')")
    @PutMapping("/rules/toggle/{id}")
    public Result<Void> toggleRule(@PathVariable Long id, @RequestParam Integer enabled) {
        if (enabled == null || (enabled != 0 && enabled != 1)) return Result.fail(400, "enabled 仅允许 0 或 1");
        if (ruleMapper.selectById(id) == null) return Result.fail(404, "策略不存在");
        ResponseRule u = new ResponseRule();
        u.setId(id);
        u.setEnabled(enabled);
        ruleMapper.updateById(u);
        return Result.ok();
    }

    // ============ 执行记录 ============

    @Operation(summary = "执行记录分页")
    @PreAuthorize("hasRole('ADMIN')")
    @GetMapping("/executions")
    public Result<PageResult<ResponseExecution>> executions(@RequestParam(defaultValue = "1") long page,
                                                             @RequestParam(defaultValue = "20") long size,
                                                             @RequestParam(required = false) Integer status,
                                                             @RequestParam(required = false) String triggerType) {
        long safePage = Math.max(1, page);
        long safeSize = Math.max(1, Math.min(size, MAX_PAGE));
        Integer safeStatus = (status != null && (status == 0 || status == 1)) ? status : null;
        if (triggerType != null && !triggerType.isBlank()) {
            if (!Set.of("AUTO", "MANUAL", "TEST").contains(triggerType)) return Result.fail(400, "触发类型非法");
        } else {
            triggerType = null;
        }
        long offset = (safePage - 1) * safeSize;
        List<ResponseExecution> records = executionMapper.selectPageExecutions(
                safeStatus, triggerType, offset, safeSize);
        long total = executionMapper.countExecutions(safeStatus, triggerType);
        return Result.ok(PageResult.of(records, total, safePage, safeSize));
    }

    @Operation(summary = "手动触发联动（异步执行，结果见执行记录）")
    @PreAuthorize("hasRole('ADMIN')")
    @PostMapping("/execute")
    public Result<Void> execute(@RequestParam Long alertId, @RequestParam Long actionId) {
        try {
            orchestrator.executeAsync(alertId, actionId);
            return Result.ok();
        } catch (IllegalArgumentException e) {
            return Result.fail(404, e.getMessage());
        }
    }

    @Operation(summary = "联动总览")
    @PreAuthorize("hasRole('ADMIN')")
    @GetMapping("/summary")
    public Result<Map<String, Object>> summary() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("actions", actionMapper.countAll());
        m.put("enabledActions", actionMapper.countEnabled(1));
        m.put("rules", ruleMapper.countAll());
        m.put("autoRules", ruleMapper.countEnabledAuto());
        m.put("executions", executionMapper.countAll());
        m.put("successes", executionMapper.countByStatus(1));
        m.put("failures", executionMapper.countByStatus(0));
        return Result.ok(m);
    }
}
