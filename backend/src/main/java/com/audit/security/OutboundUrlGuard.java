package com.audit.security;

import java.net.InetAddress;
import java.net.URI;
import java.util.Set;

/**
 * 出站 HTTP URL 安全护栏。
 *
 * <p>告警通知、响应联动和云 API 的地址来自 Web 管理端配置，若不校验，
 * 管理员或被窃取的会话可把服务端请求引向 localhost、云元数据地址等内网资源（SSRF）。
 * 本系统部署在内网，允许 RFC1918 私网回调（如 192.168.x.x 的 webhook），
 * 但禁止回环、链路本地（含 169.254.169.254 云元数据）、任意地址和多播地址。</p>
 */
public final class OutboundUrlGuard {

    private static final Set<String> ALLOWED_SCHEMES = Set.of("http", "https");

    private OutboundUrlGuard() {
    }

    /** 校验失败抛出 IllegalArgumentException，调用方应写入执行记录并返回明确错误 */
    public static void assertAllowed(String url) {
        if (url == null || url.isBlank()) {
            throw new IllegalArgumentException("URL 不能为空");
        }
        final URI uri;
        try {
            uri = URI.create(url.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("URL 格式非法", e);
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
        for (InetAddress addr : addresses) {
            String ip = addr.getHostAddress();
            if (addr.isLoopbackAddress() || addr.isLinkLocalAddress() || addr.isAnyLocalAddress()
                    || addr.isMulticastAddress() || ip.startsWith("169.254.")
                    || "0.0.0.0".equals(ip) || "::".equals(ip) || "::1".equals(ip)) {
                throw new IllegalArgumentException("禁止访问回环/链路本地/元数据地址: " + host);
            }
        }
    }
}
