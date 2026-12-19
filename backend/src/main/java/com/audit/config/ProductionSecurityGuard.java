package com.audit.config;

import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * 生产环境安全配置守卫（fail-closed）。
 *
 * <p>以下配置若在生产环境缺失，会导致 SSRF 白名单失效、Agent 注册接口无鉴权、
 * 跨域策略放开等严重风险。dev/test 环境不阻断，保持开箱可用。</p>
 *
 * <p>与 JwtUtil 的密钥校验形成互补：JwtUtil 校验签名密钥，本类校验网络/注册面配置。</p>
 */
@Slf4j
@Component
public class ProductionSecurityGuard {

    @Value("${spring.profiles.active:dev}")
    private String activeProfile;

    /** Syslog 可信源网段白名单（CIDR，逗号分隔） */
    @Value("${netty.syslog.allowed-sources:}")
    private String syslogAllowedSources;

    /** Agent 注册接入口令 */
    @Value("${audit.agent.enroll-token:}")
    private String enrollToken;

    /** 前端 Origin 白名单 */
    @Value("${audit.cors.allowed-origins:}")
    private String corsOrigins;

    /** 生命周期存储卷根目录白名单（有安全默认值，仅做提示，不阻断） */
    @Value("${audit.storage.lifecycle.allowed-volume-roots:}")
    private String volumeRoots;

    @PostConstruct
    public void validate() {
        if (!"prod".equalsIgnoreCase(activeProfile == null ? "" : activeProfile.trim())) {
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
        if (isBlank(volumeRoots)) {
            log.warn("生产环境建议显式配置 AUDIT_STORAGE_VOLUME_ROOTS，收紧存储卷根目录白名单");
        }
        log.info("生产安全配置校验通过：Syslog 可信源 / Agent 注册口令 / CORS 白名单均已配置");
    }

    private static boolean isBlank(String s) {
        return s == null || s.isBlank();
    }
}
