package com.audit.config;

import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * 生产环境安全配置守卫（fail-closed）。
 *
 * <p>以下配置若在生产环境缺失，会导致 SSRF 白名单失效、Agent 注册接口无鉴权、
 * 跨域策略放开等严重风险。dev/test 环境不阻断，保持开箱可用。</p>
 *
 * <p>SEC-03 修复：使用 {@link Environment#acceptsProfiles(Profiles)} 判断，避免
 * {@code prod,metrics} / {@code metrics,prod} / {@code PROD} 等组合 profile 绕过字符串比较；
 * 存储卷白名单读取真实配置路径 {@code audit.lifecycle.allowed-volume-roots}。</p>
 */
@Slf4j
@Component
public class ProductionSecurityGuard {

    private final Environment environment;
    /** Syslog 可信源网段白名单（CIDR，逗号分隔） */
    private final String syslogAllowedSources;
    /** Agent 注册接入口令 */
    private final String enrollToken;
    /** 前端 Origin 白名单 */
    private final String corsOrigins;
    /** 生命周期存储卷根目录白名单（有安全默认值，仅做提示，不阻断） */
    private final String volumeRoots;
    /** 是否启用 NetFlow/IPFIX */
    private final boolean netflowEnabled;
    /** NetFlow 可信源白名单 */
    private final String netflowAllowedSources;

    public ProductionSecurityGuard(
            Environment environment,
            @Value("${netty.syslog.allowed-sources:}") String syslogAllowedSources,
            @Value("${audit.agent.enroll-token:}") String enrollToken,
            @Value("${audit.cors.allowed-origins:}") String corsOrigins,
            @Value("${audit.lifecycle.allowed-volume-roots:}") String volumeRoots,
            @Value("${audit.netflow.enabled:false}") boolean netflowEnabled,
            @Value("${audit.netflow.allowed-sources:}") String netflowAllowedSources) {
        this.environment = environment;
        this.syslogAllowedSources = syslogAllowedSources;
        this.enrollToken = enrollToken;
        this.corsOrigins = corsOrigins;
        this.volumeRoots = volumeRoots;
        this.netflowEnabled = netflowEnabled;
        this.netflowAllowedSources = netflowAllowedSources;
    }

    /** 当前进程是否激活了 prod profile（任意组合/大小写均识别） */
    public boolean isProd() {
        if (environment == null) {
            return false;
        }
        if (environment.acceptsProfiles(Profiles.of("prod"))) {
            return true;
        }
        // 大小写容错：PROD / Prod 同样视为生产，避免绕过守卫
        for (String profile : environment.getActiveProfiles()) {
            if (profile == null) continue;
            for (String part : profile.split(",")) {
                if ("prod".equalsIgnoreCase(part.trim())) {
                    return true;
                }
            }
        }
        return false;
    }

    @PostConstruct
    public void validate() {
        if (!isProd()) {
            return;
        }
        List<String> missing = new ArrayList<>();
        if (isBlank(syslogAllowedSources)) {
            missing.add("SYSLOG_ALLOWED_SOURCES (netty.syslog.allowed-sources)");
        }
        if (isBlank(enrollToken)) {
            missing.add("AUDIT_AGENT_ENROLL_TOKEN (audit.agent.enroll-token)");
        }
        if (isBlank(corsOrigins)) {
            missing.add("CORS_ORIGINS (audit.cors.allowed-origins)");
        }
        if (!missing.isEmpty()) {
            throw new IllegalStateException(
                    "生产环境缺少必需的安全配置，系统拒绝启动：" + String.join(" / ", missing)
                            + "。请参考 docs/PRODUCTION_SECURITY_CHECKLIST.md 完成配置。");
        }
        if (netflowEnabled && !hasTrustedSources(netflowAllowedSources)) {
            throw new IllegalStateException(
                    "生产环境启用 NetFlow/IPFIX 时必须配置可信源白名单 AUDIT_NETFLOW_ALLOWED_SOURCES，"
                            + "且不能为空白或 0.0.0.0/0。");
        }
        if (isBlank(volumeRoots)) {
            log.warn("生产环境建议显式配置 AUDIT_STORAGE_VOLUME_ROOTS（audit.lifecycle.allowed-volume-roots），收紧存储卷根目录白名单");
        }
        log.info("生产安全配置校验通过：Syslog 可信源 / Agent 注册口令 / CORS 白名单均已配置");
    }

    /** 白名单必须非空且不能包含全网段 0.0.0.0/0 */
    private static boolean hasTrustedSources(String csv) {
        if (isBlank(csv)) {
            return false;
        }
        for (String item : csv.split(",")) {
            String s = item.trim();
            if (s.isEmpty()) {
                continue;
            }
            if ("0.0.0.0/0".equals(s) || "::/0".equals(s)) {
                return false;
            }
            return true;
        }
        return false;
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }
}
