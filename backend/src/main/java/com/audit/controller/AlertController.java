package com.audit.controller;

import com.audit.common.PageResult;
import com.audit.common.Result;
import com.audit.entity.AlertEvent;
import com.audit.service.AlertService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 告警管理控制器
 */
@Tag(name = "告警管理", description = "安全告警事件")
@RestController
@RequestMapping("/alerts")
@RequiredArgsConstructor
public class AlertController {

    private static final long MAX_PAGE_SIZE = 200;
    private static final int MAX_REMARK_LEN = 500;
    /** 0未处理 1处理中 2已忽略 3已闭环 */
    private static final Set<Integer> VALID_STATUS = Set.of(0, 1, 2, 3);

    private final AlertService alertService;

    @Operation(summary = "分页查询告警")
    @PostMapping("/page")
    public Result<PageResult<AlertEvent>> page(@RequestBody Map<String, Object> query,
                                               @RequestParam(defaultValue = "1") long page,
                                               @RequestParam(defaultValue = "20") long size) {
        return Result.ok(alertService.page(query, Math.max(1, page),
                Math.max(1, Math.min(size, MAX_PAGE_SIZE))));
    }

    @Operation(summary = "告警处置")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR')")
    @PutMapping("/handle/{id}")
    public Result<Void> handle(@PathVariable Long id, @RequestBody Map<String, Object> body) {
        Integer status;
        try {
            status = body.get("status") == null ? null : Integer.valueOf(body.get("status").toString());
        } catch (NumberFormatException e) {
            return Result.fail(400, "处置状态非法");
        }
        if (status == null || !VALID_STATUS.contains(status)) {
            return Result.fail(400, "处置状态仅允许 0/1/2/3");
        }
        String remark = body.get("remark") == null ? "" : String.valueOf(body.get("remark"));
        if (remark.length() > MAX_REMARK_LEN) {
            return Result.fail(400, "处置备注长度不能超过 " + MAX_REMARK_LEN + " 字符");
        }
        // 安全修复：处置人从认证上下文取，不接受客户端伪造
        String handleBy = SecurityContextHolder.getContext().getAuthentication() == null
                ? "unknown" : SecurityContextHolder.getContext().getAuthentication().getName();
        boolean updated = alertService.handle(id, status, handleBy, remark);
        return updated ? Result.ok() : Result.fail(404, "告警不存在");
    }

    @Operation(summary = "告警统计")
    @GetMapping("/statistics")
    public Result<Map<String, Object>> statistics() {
        return Result.ok(alertService.statistics());
    }

    @Operation(summary = "告警真/误报反馈（R2 误报治理：误报同时把未处置告警置为已忽略）")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR')")
    @PutMapping("/feedback/{id}")
    public Result<Void> feedback(@PathVariable Long id, @RequestBody Map<String, Object> body) {
        String verdict = body.get("verdict") == null ? null : String.valueOf(body.get("verdict")).trim();
        if (verdict == null || !(verdict.equals("TRUE_POSITIVE") || verdict.equals("FALSE_POSITIVE"))) {
            return Result.fail(400, "verdict 仅允许 TRUE_POSITIVE / FALSE_POSITIVE");
        }
        String remark = body.get("remark") == null ? null : String.valueOf(body.get("remark"));
        if (remark != null && remark.length() > MAX_REMARK_LEN) {
            return Result.fail(400, "备注长度不能超过 " + MAX_REMARK_LEN + " 字符");
        }
        String operator = SecurityContextHolder.getContext().getAuthentication() == null
                ? "unknown" : SecurityContextHolder.getContext().getAuthentication().getName();
        boolean ok = alertService.feedback(id, verdict, operator, remark);
        return ok ? Result.ok() : Result.fail(404, "告警不存在");
    }

    @Operation(summary = "误报治理总览（告警量/真报/误报/误报率/MTTD/MTTR/事件与抑制概况）")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','SEC_ADMIN','AUDIT_ADMIN')")
    @GetMapping("/governance/overview")
    public Result<Map<String, Object>> governanceOverview(@RequestParam(required = false) Integer days) {
        return Result.ok(alertService.governanceOverview(days));
    }

    @Operation(summary = "规则误报率排行（TOP 规则，按告警量倒序）")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','SEC_ADMIN','AUDIT_ADMIN')")
    @GetMapping("/governance/rules")
    public Result<List<Map<String, Object>>> governanceRules(@RequestParam(required = false) Integer days,
                                                              @RequestParam(required = false) Integer limit) {
        return Result.ok(alertService.governanceRules(days, limit));
    }
}
