package com.audit.controller;

import com.audit.common.Result;
import com.audit.service.SavedSearchService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/** R5 保存的检索管理接口。 */
@Tag(name = "保存的检索", description = "管道语句与检索条件的保存、改名、执行")
@RestController
@RequestMapping("/saved-searches")
@RequiredArgsConstructor
public class SavedSearchController {

    private final SavedSearchService service;

    @Operation(summary = "保存的检索列表")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN','AUDITOR','AUDIT_ADMIN')")
    @GetMapping
    public Result<?> list(@RequestParam(defaultValue = "1") long page,
                          @RequestParam(defaultValue = "20") long size) {
        return Result.ok(service.list(page, Math.min(Math.max(size, 1), 200)));
    }

    @Operation(summary = "新建保存的检索")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    @PostMapping
    public Result<?> create(@RequestBody Map<String, Object> body) {
        try {
            return Result.ok(service.create(str(body, "name"), str(body, "pipe"),
                    str(body, "queryJson"), username()));
        } catch (IllegalArgumentException e) {
            return Result.fail(400, e.getMessage());
        }
    }

    @Operation(summary = "改名")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    @PutMapping("/{id}")
    public Result<?> rename(@PathVariable Long id, @RequestBody Map<String, Object> body) {
        try {
            return Result.ok(service.rename(id, str(body, "name")));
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

    @Operation(summary = "立即执行保存的检索")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN','AUDITOR','AUDIT_ADMIN')")
    @PostMapping("/{id}/run")
    public Result<?> run(@PathVariable Long id) {
        try {
            return Result.ok(service.execute(id));
        } catch (IllegalArgumentException e) {
            return Result.fail(400, e.getMessage());
        }
    }

    private String username() {
        return SecurityContextHolder.getContext().getAuthentication() == null
                ? "unknown" : SecurityContextHolder.getContext().getAuthentication().getName();
    }

    private static String str(Map<String, Object> body, String key) {
        Object v = body == null ? null : body.get(key);
        return v == null ? null : String.valueOf(v);
    }
}
