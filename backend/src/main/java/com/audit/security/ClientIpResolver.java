package com.audit.security;

import com.audit.service.RuntimeSettings;
import com.audit.utils.IpUtils;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.Arrays;
import java.util.List;

/**
 * 客户端真实 IP 解析（统一入口）
 *
 * <p>登录失败锁定、操作日志、可信 IP 访问控制等安全组件必须使用同一套
 * IP 解析规则，否则攻击者可针对解析行为不一致的组件伪造来源绕过防护。</p>
 *
 * <p>规则：仅当直连对端是已配置的可信反向代理（audit.security.trusted-proxies）
 * 时才采信 X-Forwarded-For 的第一个地址；否则一律使用直连对端地址，
 * 杜绝伪造请求头绕过白名单/锁定。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class ClientIpResolver {

    private final RuntimeSettings runtimeSettings;
    /** 通配配置告警只打印一次，避免每请求刷日志 */
    private volatile boolean wildcardWarned;

    public String resolve(HttpServletRequest request) {
        String remote = IpUtils.normalize(request.getRemoteAddr());
        // 每次请求读取运行时快照：设置页修改可信代理后无需重启立即生效
        String trustedProxies = runtimeSettings.get("audit.security.trusted-proxies", "");
        List<String> trusted = trustedProxies == null || trustedProxies.isBlank()
                ? List.of()
                : Arrays.stream(trustedProxies.split(","))
                        .map(String::trim)
                        .filter(s -> !s.isEmpty())
                        .filter(this::notWildcard)
                        .toList();
        if (!IpUtils.inAny(trusted, remote)) {
            return remote;
        }
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            String first = forwarded.split(",")[0].trim();
            if (IpUtils.isIpLiteral(first)) {
                return IpUtils.normalize(first);
            }
        }
        return remote;
    }

    /**
     * 拒绝「全放行」的可信代理配置（0.0.0.0/0、::/0、*）。
     *
     * <p>这类配置会让任意直连方都通过可信代理校验，攻击者只需伪造
     * X-Forwarded-For 即可为每次尝试换一个新来源 IP，从而完全绕过登录失败锁定
     * 与验证码限流——属于灾难性误配置，必须在解析层直接忽略。</p>
     */
    private boolean notWildcard(String pattern) {
        if (pattern == null) {
            return false;
        }
        String p = pattern.trim();
        boolean wildcard = "*".equals(p) || "any".equalsIgnoreCase(p);
        if (!wildcard) {
            int slash = p.indexOf('/');
            if (slash > 0) {
                try {
                    wildcard = Integer.parseInt(p.substring(slash + 1).trim()) == 0;
                } catch (NumberFormatException ignore) {
                    wildcard = false;
                }
            }
        }
        if (wildcard && !wildcardWarned) {
            wildcardWarned = true;
            log.warn("可信代理配置包含全放行网段[{}]，已忽略：该配置会使 X-Forwarded-For 可被伪造，导致登录锁定被绕过", p);
        }
        return !wildcard;
    }
}
