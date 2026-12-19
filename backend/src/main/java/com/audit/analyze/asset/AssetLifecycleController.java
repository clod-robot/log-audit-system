package com.audit.analyze.asset;

import com.audit.common.Result;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/** 资产统一管理扩展：自动发现 / 健康探测 / 等保定级 / 生命周期 */
@Tag(name = "资产统一管理", description = "自动发现与全生命周期")
@RestController
@RequestMapping("/assets")
@RequiredArgsConstructor
public class AssetLifecycleController {

    private final AssetLifecycleService service;

    @Operation(summary = "自动发现预览与纳管")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR')")
    @PostMapping("/discover")
    public Result<Map<String, Object>> discover(@RequestParam(defaultValue = "168") int hours,
                                                @RequestParam(defaultValue = "100") int limit) {
        return Result.ok(service.discover(hours, limit));
    }

    @Operation(summary = "在线状态探测")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR')")
    @PostMapping("/probe")
    public Result<Map<String, Object>> probe(@RequestParam(defaultValue = "50") int limit) {
        return Result.ok(service.probe(limit));
    }

    @Operation(summary = "风险评分刷新")
    @PostMapping("/refresh-risk")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR')")
    public Result<Void> refreshRisk() {
        service.refreshRisk();
        return Result.ok();
    }

    @Operation(summary = "资产生命周期变更")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR')")
    @PutMapping("/{id}/lifecycle")
    public Result<Void> lifecycle(@PathVariable Long id, @RequestParam String status) {
        String user = SecurityContextHolder.getContext().getAuthentication() == null
                ? "SYSTEM" : SecurityContextHolder.getContext().getAuthentication().getName();
        return service.changeLifecycle(id, status, user) ? Result.ok() : Result.fail(400, "资产不存在或状态非法");
    }

    @Operation(summary = "资产画像（风险TOP + 最近发现）")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','SYS_ADMIN','AUDIT_ADMIN')")
    @GetMapping("/profile")
    public Result<Map<String, Object>> profile() {
        return Result.ok(service.profile());
    }

    @Operation(summary = "资产详情与生命周期留痕")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','SYS_ADMIN','AUDIT_ADMIN')")
    @GetMapping("/{id}/detail")
    public Result<Map<String, Object>> detail(@PathVariable Long id) {
        Map<String, Object> detail = service.detail(id);
        return detail == null ? Result.fail(404, "资产不存在") : Result.ok(detail);
    }
}
