package com.audit.incident;

import com.audit.common.PageResult;
import com.audit.common.Result;
import com.audit.entity.Incident;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * 事件中心控制器（Incident/Case）：列表、详情（时间线 + 关联告警）、状态流转、指派、备注、统计。
 */
@Tag(name = "事件中心", description = "告警归并后的安全事件运营：状态机、责任人、SLA、时间线、闭环备注")
@RestController
@RequestMapping("/incidents")
@RequiredArgsConstructor
public class IncidentController {

    private static final long MAX_PAGE_SIZE = 200;

    private final IncidentService incidentService;

    @Operation(summary = "事件分页查询")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN','AUDIT_ADMIN','AUDITOR','OPERATOR')")
    @PostMapping("/page")
    public Result<PageResult<Incident>> page(@RequestBody(required = false) Map<String, Object> query,
                                             @RequestParam(defaultValue = "1") long page,
                                             @RequestParam(defaultValue = "20") long size) {
        long p = Math.max(1, page);
        long s = Math.max(1, Math.min(size, MAX_PAGE_SIZE));
        return Result.ok(incidentService.page(query == null ? Map.of() : query, p, s));
    }

    @Operation(summary = "事件统计（状态/严重度/超时/MTTR）")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN','AUDIT_ADMIN','AUDITOR','OPERATOR')")
    @GetMapping("/statistics")
    public Result<Map<String, Object>> statistics(@RequestParam(required = false) Integer days) {
        return Result.ok(incidentService.statistics(days));
    }

    @Operation(summary = "事件详情（含时间线与关联告警证据链）")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN','AUDIT_ADMIN','AUDITOR','OPERATOR')")
    @GetMapping("/{id}")
    public Result<Map<String, Object>> detail(@PathVariable Long id) {
        Map<String, Object> d = incidentService.detail(id);
        return d == null ? Result.fail(404, "事件不存在") : Result.ok(d);
    }

    @Operation(summary = "事件状态流转（NEW→IN_PROGRESS→CLOSED/FALSE_POSITIVE，闭环必填备注）")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN','AUDIT_ADMIN','AUDITOR')")
    @PutMapping("/{id}/status")
    public Result<Incident> changeStatus(@PathVariable Long id, @RequestBody Map<String, Object> body) {
        String target = body.get("status") == null ? null : String.valueOf(body.get("status"));
        String remark = body.get("remark") == null ? null : String.valueOf(body.get("remark"));
        Incident inc = incidentService.changeStatus(id, target, operator(), remark);
        return inc == null ? Result.fail(404, "事件不存在") : Result.ok(inc);
    }

    @Operation(summary = "指派责任人")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN','AUDIT_ADMIN','AUDITOR')")
    @PutMapping("/{id}/assign")
    public Result<Incident> assign(@PathVariable Long id, @RequestBody Map<String, Object> body) {
        String assignee = body.get("assignee") == null ? null : String.valueOf(body.get("assignee"));
        Incident inc = incidentService.assign(id, assignee, operator());
        return inc == null ? Result.fail(404, "事件不存在") : Result.ok(inc);
    }

    @Operation(summary = "追加事件备注（写入时间线）")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN','AUDIT_ADMIN','AUDITOR')")
    @PostMapping("/{id}/note")
    public Result<Void> note(@PathVariable Long id, @RequestBody Map<String, Object> body) {
        String content = body.get("content") == null ? null : String.valueOf(body.get("content"));
        return incidentService.addNote(id, content, operator()) ? Result.ok() : Result.fail(404, "事件不存在");
    }

    /** 操作人从认证上下文取，不接受客户端伪造 */
    private static String operator() {
        var auth = SecurityContextHolder.getContext().getAuthentication();
        return auth == null ? "unknown" : auth.getName();
    }
}
