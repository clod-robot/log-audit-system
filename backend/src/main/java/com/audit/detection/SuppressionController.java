package com.audit.detection;

import com.audit.common.Result;
import com.audit.entity.AlertSuppression;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/**
 * 告警抑制规则管理（R2 误报治理）：按 规则 / 实体 / 过期时间 抑制告警生成。
 */
@Tag(name = "误报治理", description = "告警抑制规则（带过期时间，禁止无条件全量抑制）")
@RestController
@RequestMapping("/suppressions")
@RequiredArgsConstructor
public class SuppressionController {

    private final AlertSuppressionService service;

    @Operation(summary = "抑制规则列表")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN','AUDITOR','AUDIT_ADMIN')")
    @GetMapping
    public Result<List<AlertSuppression>> list(@RequestParam(required = false) Integer enabled) {
        return Result.ok(service.list(enabled));
    }

    @Operation(summary = "新增抑制规则（至少填写一个限定条件，必须设置未来过期时间）")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    @PostMapping
    public Result<AlertSuppression> create(@RequestBody AlertSuppression in) {
        return Result.ok(service.create(in, operator()));
    }

    @Operation(summary = "修改抑制规则")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    @PutMapping("/{id}")
    public Result<AlertSuppression> update(@PathVariable Long id, @RequestBody AlertSuppression in) {
        AlertSuppression s = service.update(id, in, operator());
        return s == null ? Result.fail(404, "抑制规则不存在") : Result.ok(s);
    }

    @Operation(summary = "启用/停用抑制规则")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    @PutMapping("/{id}/toggle")
    public Result<Void> toggle(@PathVariable Long id, @RequestParam Boolean enabled) {
        if (enabled == null) return Result.fail(400, "缺少 enabled");
        return service.toggle(id, enabled) ? Result.ok() : Result.fail(404, "抑制规则不存在");
    }

    @Operation(summary = "删除抑制规则")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    @DeleteMapping("/{id}")
    public Result<Void> delete(@PathVariable Long id) {
        return service.delete(id) ? Result.ok() : Result.fail(404, "抑制规则不存在");
    }

    private static String operator() {
        var auth = SecurityContextHolder.getContext().getAuthentication();
        return auth == null ? "unknown" : auth.getName();
    }
}
