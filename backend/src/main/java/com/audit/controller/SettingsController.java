package com.audit.controller;

import com.audit.common.Result;
import com.audit.security.ClientIpResolver;
import com.audit.service.RuntimeSettings;
import com.audit.service.SettingsService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.HashMap;
import java.util.Map;

/**
 * 系统设置（仅管理员）
 *
 * <p>把散落在 application.yml / 环境变量中的可运维配置集中到 Web 管理端展示与修改：
 * 基础（留存/告警/规则引擎）、网络与接入（Syslog/CORS/可信代理）、NTP 时间同步。
 * 写入走 sys_config 覆盖值；需重启的键在保存时明确返回。</p>
 */
@Tag(name = "系统设置")
@RestController
@RequestMapping("/settings")
@RequiredArgsConstructor
@PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
public class SettingsController {

    private final SettingsService settingsService;
    private final ClientIpResolver clientIpResolver;
    private final RuntimeSettings runtimeSettings;

    @Operation(summary = "全量设置视图（配置项 + 系统信息 + NTP 状态）")
    @GetMapping
    public Result<Map<String, Object>> all() {
        return Result.ok(settingsService.all());
    }

    @Operation(summary = "批量保存配置", description = "body: {\"items\": {key: value}}；返回需重启生效的键")
    @PutMapping
    public Result<Map<String, Object>> save(@RequestBody Map<String, Object> body) {
        try {
            return Result.ok(settingsService.save(body, currentOperator()));
        } catch (IllegalArgumentException e) {
            return Result.fail(400, e.getMessage());
        }
    }

    @Operation(summary = "当前访问者 IP 与可信IP控制状态", description = "供「网络管理」页一键添加当前 IP 到白名单")
    @GetMapping("/my-ip")
    public Result<Map<String, Object>> myIp(HttpServletRequest request) {
        Map<String, Object> m = new HashMap<>();
        m.put("ip", clientIpResolver.resolve(request));
        m.put("enabled", runtimeSettings.getBool("audit.security.trusted-ips-enabled", true));
        m.put("initialized", runtimeSettings.rawOverrides()
                .containsKey(SecurityConfigKeys.TRUSTED_IPS_KEY));
        return Result.ok(m);
    }

    /** 复用 SecurityConfig 中的配置键常量，避免字符串漂移 */
    private static final class SecurityConfigKeys {
        static final String TRUSTED_IPS_KEY = "audit.security.trusted-ips";
    }

    @Operation(summary = "NTP 实时同步状态")
    @GetMapping("/ntp/status")
    public Result<Map<String, Object>> ntpStatus() {
        return Result.ok(settingsService.ntpStatus());
    }

    @Operation(summary = "应用 NTP 配置", description = "写入 systemd-timesyncd 并重启时间同步服务")
    @PostMapping("/ntp/apply")
    public Result<Map<String, Object>> ntpApply(@RequestBody Map<String, Object> body) {
        try {
            return Result.ok(settingsService.applyNtp(body));
        } catch (IllegalArgumentException e) {
            return Result.fail(400, e.getMessage());
        }
    }

    private String currentOperator() {
        try {
            var auth = org.springframework.security.core.context.SecurityContextHolder
                    .getContext().getAuthentication();
            return auth != null ? auth.getName() : "unknown";
        } catch (Exception e) {
            return "unknown";
        }
    }
}
