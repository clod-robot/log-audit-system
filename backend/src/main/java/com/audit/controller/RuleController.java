package com.audit.controller;

import com.audit.common.PageResult;
import com.audit.common.Result;
import com.audit.entity.SecurityRule;
import com.audit.mapper.SecurityRuleMapper;
import com.audit.rule.RuleEngine;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.Set;

/**
 * 规则管理控制器
 */
@Tag(name = "规则管理", description = "关联分析规则配置")
@RestController
@RequestMapping("/rules")
@RequiredArgsConstructor
public class RuleController {

    private static final long MAX_PAGE_SIZE = 200;
    private static final Set<String> RULE_TYPES = Set.of("simple", "threshold", "correlation", "aggregate");
    private static final int MAX_REGEX_LEN = 512;

    private final SecurityRuleMapper ruleMapper;
    private final RuleEngine ruleEngine;

    @Operation(summary = "分页查询规则")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN','AUDITOR','AUDIT_ADMIN')")
    @GetMapping("/page")
    public Result<PageResult<SecurityRule>> page(@RequestParam(defaultValue = "1") long page,
                                                 @RequestParam(defaultValue = "20") long size,
                                                 @RequestParam(required = false) String category,
                                                 @RequestParam(required = false) String ruleType,
                                                 @RequestParam(required = false) String keyword) {
        long safePage = Math.max(1, page);
        long safeSize = Math.max(1, Math.min(size, MAX_PAGE_SIZE));
        String cat = category != null && !category.isBlank() ? category : null;
        String type = ruleType;
        if (type != null && !type.isBlank()) {
            if (!RULE_TYPES.contains(type)) {
                return Result.fail(400, "规则类型仅支持 simple/threshold/correlation/aggregate");
            }
        } else {
            type = null;
        }
        String kw = keyword == null || keyword.isBlank()
                ? null : (keyword.length() > 128 ? keyword.substring(0, 128) : keyword);
        long offset = (safePage - 1) * safeSize;
        java.util.List<SecurityRule> list = ruleMapper.searchPage(offset, safeSize, cat, type, kw);
        long total = ruleMapper.countSearch(cat, type, kw);
        return Result.ok(PageResult.of(list, total, safePage, safeSize));
    }

    @Operation(summary = "规则统计")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN','AUDITOR','AUDIT_ADMIN')")
    @GetMapping("/statistics")
    public Result<java.util.Map<String, Object>> statistics() {
        long total = ruleMapper.countAll();
        long enabled = ruleMapper.countEnabled();
        long builtin = ruleMapper.countBuiltin();
        java.util.Map<String, Object> m = new java.util.LinkedHashMap<>();
        m.put("total", total);
        m.put("enabled", enabled);
        m.put("builtin", builtin);
        m.put("custom", Math.max(0, total - builtin));
        return Result.ok(m);
    }

    @Operation(summary = "新增/修改自定义规则")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    @PostMapping("/save")
    public Result<Void> save(@RequestBody SecurityRule rule) {
        String error = validate(rule);
        if (error != null) {
            return Result.fail(400, error);
        }
        if (rule.getId() == null) {
            rule.setBuiltin(0);
            rule.setEnabled(1);
            rule.setHitCount(0L);
            rule.setDeleted(0L);
            if (rule.getRuleCode() == null || rule.getRuleCode().isBlank()) {
                rule.setRuleCode("CUSTOM-" + java.util.UUID.randomUUID().toString().substring(0, 8).toUpperCase());
            }
            ruleMapper.insert(rule);
        } else {
            SecurityRule existing = ruleMapper.selectById(rule.getId());
            if (existing == null) {
                return Result.fail(404, "规则不存在");
            }
            // 内置规则不允许通过接口改写，避免被篡改为静默规则或注入高危正则
            if (existing.getBuiltin() != null && existing.getBuiltin() == 1) {
                return Result.fail(403, "内置规则不允许修改，仅可启停");
            }
            // 只允许更新可编辑字段，忽略 builtin/deleted/hitCount 等客户端可伪造字段
            SecurityRule update = new SecurityRule();
            update.setId(rule.getId());
            update.setRuleCode(existing.getRuleCode());
            update.setRuleName(rule.getRuleName());
            update.setRuleCategory(rule.getRuleCategory());
            update.setRuleType(rule.getRuleType());
            update.setThreatLevel(rule.getThreatLevel());
            update.setRiskScore(rule.getRiskScore());
            update.setConditionExpr(rule.getConditionExpr());
            update.setTimeWindow(rule.getTimeWindow());
            update.setThreshold(rule.getThreshold());
            update.setDescription(rule.getDescription());
            ruleMapper.updateById(update);
        }
        ruleEngine.reloadRulesQuietly();
        return Result.ok();
    }

    @Operation(summary = "启用/禁用规则")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    @PutMapping("/toggle/{id}")
    public Result<Void> toggle(@PathVariable Long id, @RequestParam Integer enabled) {
        if (enabled == null || (enabled != 0 && enabled != 1)) {
            return Result.fail(400, "enabled 仅允许 0 或 1");
        }
        if (ruleMapper.selectById(id) == null) {
            return Result.fail(404, "规则不存在");
        }
        SecurityRule r = new SecurityRule();
        r.setId(id);
        r.setEnabled(enabled);
        ruleMapper.updateById(r);
        ruleEngine.reloadRulesQuietly();
        return Result.ok();
    }

    @Operation(summary = "删除自定义规则")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    @DeleteMapping("/{id}")
    public Result<Void> delete(@PathVariable Long id) {
        SecurityRule existing = ruleMapper.selectById(id);
        if (existing == null) {
            return Result.fail(404, "规则不存在");
        }
        if (existing.getBuiltin() != null && existing.getBuiltin() == 1) {
            return Result.fail(403, "内置规则不允许删除");
        }
        ruleMapper.deleteById(id);
        ruleEngine.reloadRulesQuietly();
        return Result.ok();
    }

    @Operation(summary = "重新加载规则到引擎")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    @PostMapping("/reload")
    public Result<Integer> reload() {
        return Result.ok(ruleEngine.reloadRules());
    }

    private static String validate(SecurityRule rule) {
        if (rule.getRuleName() == null || rule.getRuleName().isBlank() || rule.getRuleName().length() > 128) {
            return "规则名称不能为空且不超过 128 字符";
        }
        if (rule.getRuleCategory() == null || rule.getRuleCategory().isBlank() || rule.getRuleCategory().length() > 64) {
            return "规则分类不能为空且不超过 64 字符";
        }
        if (!RULE_TYPES.contains(rule.getRuleType())) {
            return "规则类型仅支持 simple/threshold/correlation/aggregate";
        }
        String expr = rule.getConditionExpr();
        if (expr == null || expr.isBlank() || expr.length() > MAX_REGEX_LEN) {
            return "条件表达式不能为空且不超过 " + MAX_REGEX_LEN + " 字符";
        }
        try {
            java.util.regex.Pattern.compile(expr);
        } catch (Exception e) {
            return "条件表达式不是合法正则: " + e.getMessage();
        }
        if (rule.getThreatLevel() == null || rule.getThreatLevel() < 1 || rule.getThreatLevel() > 5) {
            return "威胁等级必须为 1-5";
        }
        if (rule.getRiskScore() == null || rule.getRiskScore() < 0 || rule.getRiskScore() > 100) {
            return "风险分值必须为 0-100";
        }
        if (rule.getTimeWindow() != null && (rule.getTimeWindow() < 1 || rule.getTimeWindow() > 86400)) {
            return "时间窗口必须为 1-86400 秒";
        }
        if (rule.getThreshold() != null && (rule.getThreshold() < 1 || rule.getThreshold() > 1_000_000)) {
            return "触发阈值必须为 1-1000000";
        }
        if (rule.getDescription() != null && rule.getDescription().length() > 512) {
            return "规则描述不能超过 512 字符";
        }
        return null;
    }
}
