package com.audit.controller;

import com.audit.common.Result;
import com.audit.service.ScheduledSearchService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/** R5 定时检索管理接口。 */
@Tag(name = "定时检索", description = "cron 调度、启停与执行历史")
@RestController
@RequestMapping("/scheduled-searches")
@RequiredArgsConstructor
public class ScheduledSearchController {

    private final ScheduledSearchService service;

    @Operation(summary = "定时检索列表")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN','AUDITOR','AUDIT_ADMIN')")
    @GetMapping
    public Result<?> list(@RequestParam(defaultValue = "1") long page,
                          @RequestParam(defaultValue = "20") long size) {
        return Result.ok(service.list(page, Math.min(Math.max(size, 1), 200)));
    }

    @Operation(summary = "新建定时检索")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    @PostMapping
    public Result<?> create(@RequestBody Map<String, Object> body) {
        try {
            Long savedId = body == null || body.get("savedId") == null ? null
                    : Long.valueOf(String.valueOf(body.get("savedId")));
            Integer enabled = body == null || body.get("enabled") == null ? 1
                    : Integer.valueOf(String.valueOf(body.get("enabled")));
            String owner = SecurityContextHolder.getContext().getAuthentication() == null
                    ? "unknown" : SecurityContextHolder.getContext().getAuthentication().getName();
            return Result.ok(service.create(savedId, str(body, "name"), str(body, "cron"), enabled,
                    str(body, "notifyMode"), owner));
        } catch (IllegalArgumentException e) {
            return Result.fail(400, e.getMessage());
        }
    }

    @Operation(summary = "启停")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    @PutMapping("/{id}/toggle")
    public Result<?> toggle(@PathVariable Long id, @RequestBody Map<String, Object> body) {
        try {
            Integer enabled = body == null || body.get("enabled") == null ? 0
                    : Integer.valueOf(String.valueOf(body.get("enabled")));
            return Result.ok(service.toggle(id, enabled));
        } catch (IllegalArgumentException e) {
            return Result.fail(400, e.getMessage());
        }
    }

    @Operation(summary = "删除")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    @DeleteMapping("/{id}")
    public Result<?> delete(@PathVariable Long id) {
        try {
            return Result.ok(service.delete(id));
        } catch (IllegalArgumentException e) {
            return Result.fail(400, e.getMessage());
        }
    }

    @Operation(summary = "执行历史")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN','AUDITOR','AUDIT_ADMIN')")
    @GetMapping("/{id}/runs")
    public Result<?> runs(@PathVariable Long id,
                          @RequestParam(defaultValue = "1") long page,
                          @RequestParam(defaultValue = "20") long size) {
        try {
            return Result.ok(service.runs(id, page, Math.min(Math.max(size, 1), 200)));
        } catch (IllegalArgumentException e) {
            return Result.fail(400, e.getMessage());
        }
    }

    private static String str(Map<String, Object> body, String key) {
        Object v = body == null ? null : body.get(key);
        return v == null ? null : String.valueOf(v);
    }
}
