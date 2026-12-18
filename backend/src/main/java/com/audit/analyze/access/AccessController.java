package com.audit.analyze.access;

import com.audit.common.Result;
import com.audit.entity.SysRole;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.util.*;

/** 分级分权管理：用户 / 角色 / 部门 / 数据范围 */
@Tag(name = "分级分权", description = "RBAC 与数据权限")
@RestController
@RequestMapping("/access")
@RequiredArgsConstructor
public class AccessController {

    private final AccessControlService service;

    private static String currentUser() {
        var auth = SecurityContextHolder.getContext().getAuthentication();
        return auth == null ? "" : auth.getName();
    }

    @Operation(summary = "用户列表")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','AUDIT_ADMIN','SEC_ADMIN')")
    @GetMapping("/users")
    public Result<Object> users() { return Result.ok(service.listUsers()); }

    @Operation(summary = "新增/编辑用户")
    @PostMapping("/users/save")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    public Result<Void> saveUser(@RequestBody Map<String, Object> body) {
        String err = service.saveUser(body);
        return err == null ? Result.ok() : Result.fail(400, err);
    }

    @Operation(summary = "启用/禁用用户")
    @PutMapping("/users/{id}/status")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    public Result<Void> toggle(@PathVariable Long id, @RequestParam int status) {
        return service.toggleUser(id, status) ? Result.ok() : Result.fail(404, "用户不存在");
    }

    @Operation(summary = "角色列表")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','AUDIT_ADMIN','SEC_ADMIN')")
    @GetMapping("/roles")
    public Result<Object> roles() { return Result.ok(service.listRoles()); }

    @Operation(summary = "权限点目录")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','AUDIT_ADMIN','SEC_ADMIN')")
    @GetMapping("/permissions")
    public Result<Object> permissions() { return Result.ok(service.permissionCatalog()); }

    @Operation(summary = "保存角色")
    @PostMapping("/roles/save")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    public Result<Void> saveRole(@RequestBody SysRole role) {
        String err = service.saveRole(role);
        return err == null ? Result.ok() : Result.fail(400, err);
    }

    @Operation(summary = "删除自定义角色（内置角色不可删）")
    @DeleteMapping("/roles/{id}")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    public Result<Void> deleteRole(@PathVariable Long id) {
        return service.deleteRole(id) ? Result.ok() : Result.fail(400, "角色不存在或为内置角色");
    }

    @Operation(summary = "我的权限与数据范围")
    @GetMapping("/my")
    public Result<Map<String, Object>> my() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("username", currentUser());
        m.put("permissions", service.permissionsOf(currentUser()));
        m.put("dataScope", service.dataScopeOf(currentUser()));
        return Result.ok(m);
    }

    @Operation(summary = "权限校验")
    @GetMapping("/check")
    public Result<Map<String, Object>> check(@RequestParam String permission) {
        Set<String> perms = service.permissionsOf(currentUser());
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("allowed", perms.contains("*") || perms.contains(permission));
        m.put("dataScope", service.dataScopeOf(currentUser()));
        return Result.ok(m);
    }
}
