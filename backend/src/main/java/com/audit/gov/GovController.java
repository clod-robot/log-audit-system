package com.audit.gov;

import com.audit.common.PageResult;
import com.audit.common.Result;
import com.audit.entity.OperationLog;
import com.audit.mapper.OperationLogMapper;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 三权分立治理接口。
 *
 * <p>权限矩阵（等保 2.0 三权分立）：
 * <ul>
 *   <li><b>SYS_ADMIN 系统管理员</b>：系统资源配置/服务启停/备份；禁止修改安全策略与审计日志</li>
 *   <li><b>SEC_ADMIN 安全管理员</b>：检测规则/用户权限/密码策略；禁止操作业务数据与删除审计日志</li>
 *   <li><b>AUDIT_ADMIN 审计管理员</b>：操作日志与审计日志的查看分析、监督前两者；禁止修改系统配置与账号</li>
 * </ul>
 * 全部写操作由 OperationLogAspect 异步记入 operation_log，供审计管理员追责。
 */
@Tag(name = "三权分立治理", description = "操作日志监督 / 密码策略 / 权限矩阵")
@RestController
@RequestMapping("/gov")
@RequiredArgsConstructor
public class GovController {

    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private final OperationLogMapper operationLogMapper;
    private final PasswordPolicyService passwordPolicyService;

    private static String currentUser() {
        var auth = SecurityContextHolder.getContext().getAuthentication();
        return auth == null ? "" : auth.getName();
    }

    @Operation(summary = "操作日志分页（审计管理员监督前两者）")
    @PreAuthorize("hasAnyRole('ADMIN','AUDIT_ADMIN')")
    @GetMapping("/operation-logs")
    public Result<PageResult<OperationLog>> operationLogs(
            @RequestParam(defaultValue = "1") long page,
            @RequestParam(defaultValue = "20") long size,
            @RequestParam(required = false) String username,
            @RequestParam(required = false) String httpMethod,
            @RequestParam(required = false) String keyword,
            @RequestParam(required = false) String startTime,
            @RequestParam(required = false) String endTime,
            @RequestParam(required = false) Integer success) {
        long safePage = Math.max(1, page);
        long safeSize = Math.max(1, Math.min(size, 100));
        long offset = Math.max(0, (safePage - 1) * safeSize);
        String kw = keyword == null || keyword.isBlank() ? null
                : (keyword.length() > 100 ? keyword.substring(0, 100) : keyword);
        long total = operationLogMapper.countSearch(username, httpMethod, kw, startTime, endTime, success);
        List<OperationLog> records = total == 0 ? List.of() : operationLogMapper.searchPage(
                username, httpMethod, kw, startTime, endTime, success, offset, (int) safeSize);
        return Result.ok(PageResult.of(records, total, safePage, safeSize));
    }

    @Operation(summary = "监督概览（近 7 天操作量 / 失败操作）")
    @PreAuthorize("hasAnyRole('ADMIN','AUDIT_ADMIN')")
    @GetMapping("/supervision")
    public Result<Map<String, Object>> supervision() {
        Map<String, Object> m = new LinkedHashMap<>();
        LocalDateTime now = LocalDateTime.now();
        m.put("last7d", operationLogMapper.countSince(now.minusDays(7).format(TS)));
        m.put("last24h", operationLogMapper.countSince(now.minusHours(24).format(TS)));
        m.put("passwordPolicy", passwordPolicyService.current());
        return Result.ok(m);
    }

    @Operation(summary = "密码策略查看")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN','AUDIT_ADMIN')")
    @GetMapping("/password-policy")
    public Result<Map<String, Object>> getPasswordPolicy() {
        return Result.ok(passwordPolicyService.current());
    }

    @Operation(summary = "密码策略保存（仅安全管理员）")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN')")
    @PostMapping("/password-policy")
    public Result<Void> savePasswordPolicy(@RequestBody Map<String, Object> body) {
        String err = passwordPolicyService.save(body, currentUser());
        return err == null ? Result.ok() : Result.fail(400, err);
    }

    @Operation(summary = "三权分立权限矩阵")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN','SEC_ADMIN','AUDIT_ADMIN')")
    @GetMapping("/matrix")
    public Result<Map<String, Object>> matrix() {
        Map<String, Object> m = new LinkedHashMap<>();

        Map<String, Object> sys = new LinkedHashMap<>();
        sys.put("name", "系统管理员");
        sys.put("can", List.of("系统资源配置", "采集接入运维", "存储与备份", "服务启停"));
        sys.put("cannot", List.of("修改安全策略（规则/角色/密码策略）", "修改或删除审计日志", "操作业务数据"));
        m.put("SYS_ADMIN", sys);

        Map<String, Object> sec = new LinkedHashMap<>();
        sec.put("name", "安全管理员");
        sec.put("can", List.of("检测规则管理", "用户与权限分配", "密码策略", "安全场景与合规基线"));
        sec.put("cannot", List.of("操作业务数据（资产/告警处置/取证删除）", "删除审计日志", "系统资源配置与服务启停"));
        m.put("SEC_ADMIN", sec);

        Map<String, Object> audit = new LinkedHashMap<>();
        audit.put("name", "审计管理员");
        audit.put("can", List.of("操作日志查看分析", "审计日志检索与导出", "监督系统/安全管理员操作", "密码策略查看"));
        audit.put("cannot", List.of("修改系统配置", "修改任何账号与角色", "删除任何日志", "操作业务数据"));
        m.put("AUDIT_ADMIN", audit);
        return Result.ok(m);
    }
}
