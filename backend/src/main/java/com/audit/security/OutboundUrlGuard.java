package com.audit.security;

import java.net.InetAddress;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * 出站 HTTP URL 安全护栏。
 *
 * <p>告警通知、响应联动和云 API 的地址来自 Web 管理端配置，若不校验，
 * 管理员或被窃取的会话可把服务端请求引向 localhost、云元数据地址等内网资源（SSRF）。
 * 本系统部署在内网，允许 RFC1918 私网回调（如 192.168.x.x 的 webhook），
 * 但禁止回环、链路本地（含 169.254.169.254 云元数据）、任意地址和多播地址。</p>
 *
 * <p><b>DNS rebinding 防护：</b>{@link #resolveAndValidate(String)} 在一次解析中锁定全部
 * IP 并返回，调用方应使用锁定的 IP 直连（见 {@code SsrfSafeHttp}），而不是把域名交给
 * HTTP 客户端二次解析，从而消除「校验用 A 记录、连接用 B 记录」的 TOCTOU 窗口。</p>
 */
public final class OutboundUrlGuard {

    private static final Set<String> ALLOWED_SCHEMES = Set.of("http", "https");

    private OutboundUrlGuard() {
    }

    /** 校验失败抛出 IllegalArgumentException，调用方应写入执行记录并返回明确错误 */
    public static void assertAllowed(String url) {
        resolveAndValidate(url);
    }

    /**
     * 解析并校验 URL，返回本次解析锁定的全部目标 IP。
     * 调用方必须在连接时使用这里返回的 IP（而非再次解析 host），否则无法防 DNS rebinding。
     */
    public static List<InetAddress> resolveAndValidate(String url) {
        if (url == null || url.isBlank()) {
            throw new IllegalArgumentException("URL 不能为空");
        }
        final URI uri;
        try {
            uri = URI.create(url.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("URL 格式非法", e);
        }
        // 拒绝 userinfo（user:pass@host 常被用于绕过基于 host 字符串的校验）
        if (uri.getRawUserInfo() != null && !uri.getRawUserInfo().isBlank()) {
            throw new IllegalArgumentException("URL 不允许包含 userinfo");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase();
        if (!ALLOWED_SCHEMES.contains(scheme)) {
            throw new IllegalArgumentException("仅允许 http/https 协议");
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException("URL 缺少主机名");
        }
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        String lower = host.toLowerCase();
        if ("localhost".equals(lower) || lower.endsWith(".localhost")) {
            throw new IllegalArgumentException("禁止访问本机地址");
        }
        final InetAddress[] addresses;
        try {
            addresses = InetAddress.getAllByName(host);
        } catch (Exception e) {
            throw new IllegalArgumentException("URL 主机无法解析: " + host, e);
        }
        if (addresses.length == 0) {
            throw new IllegalArgumentException("URL 主机无可用地址: " + host);
        }
        List<InetAddress> verified = new ArrayList<>(addresses.length);
        for (InetAddress addr : addresses) {
            if (isForbidden(addr)) {
                throw new IllegalArgumentException("禁止访问回环/链路本地/元数据地址: " + host);
            }
            verified.add(addr);
        }
        return List.copyOf(verified);
    }

    /** 校验单个 IP 是否为禁止访问的地址（供连接后复核使用） */
    public static boolean isForbidden(InetAddress addr) {
        if (addr == null) {
            return true;
        }
        String ip = addr.getHostAddress();
        return addr.isLoopbackAddress() || addr.isLinkLocalAddress() || addr.isAnyLocalAddress()
                || addr.isMulticastAddress() || ip.startsWith("169.254.")
                || "0.0.0.0".equals(ip) || "::".equals(ip) || "::1".equals(ip);
    }
}
