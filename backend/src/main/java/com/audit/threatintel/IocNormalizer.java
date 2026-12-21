package com.audit.threatintel;

import java.net.URI;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * IOC 值归一化工具：所有 IOC 入库与匹配前必须经过此类，保证精确匹配命中率。
 *
 * <ul>
 *   <li>ip / domain / hash：trim + 转小写；domain 去首尾点与末尾根点。</li>
 *   <li>url：解析出 host 作为 domain 匹配值，同时保留原始 url 作为整串匹配值。</li>
 *   <li>纯 IPv4 / IPv6 校验：避免把CIDR、端口等误当单 IP。</li>
 * </ul>
 */
public final class IocNormalizer {

    private static final Pattern IPV4 = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1?\\d?\\d)$");
    private static final Pattern MD5 = Pattern.compile("^[a-fA-F0-9]{32}$");
    private static final Pattern SHA256 = Pattern.compile("^[a-fA-F0-9]{64}$");
    private static final Pattern DOMAIN = Pattern.compile(
            "^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)+[a-zA-Z]{2,}$");

    private IocNormalizer() {
    }

    /** 通用归一化：去空白、转小写 */
    public static String normalize(String value) {
        if (value == null) return null;
        String v = value.trim().toLowerCase(Locale.ROOT);
        // 去掉常见的 CSV/围栏包裹符
        if (v.length() >= 2 && ((v.startsWith("\"") && v.endsWith("\""))
                || (v.startsWith("'") && v.endsWith("'")))) {
            v = v.substring(1, v.length() - 1).trim();
        }
        return v;
    }

    /** domain 归一化：去协议、路径、端口、首尾点 */
    public static String normalizeDomain(String value) {
        String v = normalize(value);
        if (v == null || v.isEmpty()) return null;
        // url 场景：抽取 host
        if (v.contains("://")) {
            try {
                v = URI.create(v).getHost();
            } catch (Exception ignored) {
                v = v.replaceFirst("^[a-z]+://", "");
            }
        }
        int slash = v.indexOf('/');
        if (slash > 0) v = v.substring(0, slash);
        int colon = v.indexOf(':');
        if (colon > 0) v = v.substring(0, colon); // 去端口（IPv6 场景在 detectType 中另行处理）
        while (v.startsWith(".")) v = v.substring(1);
        while (v.endsWith(".")) v = v.substring(0, v.length() - 1);
        return v;
    }

    /** 从 url 抽取 host（作为 domain IOC 的匹配值） */
    public static String hostFromUrl(String url) {
        String v = normalize(url);
        if (v == null || !v.contains("://")) return null;
        try {
            return URI.create(v).getHost();
        } catch (Exception e) {
            return null;
        }
    }

    /** 推断 IOC 类型；无法识别返回 null（调用方决定是否跳过） */
    public static String detectType(String value) {
        String v = normalize(value);
        if (v == null || v.isEmpty()) return null;
        if (IPV4.matcher(v).matches()) return "ip";
        // 简化的 IPv6 判断：含多个冒号且非 url（url 已在后面单独识别）
        if (!v.contains("://") && v.indexOf(':') > 0 && v.indexOf(':') != v.lastIndexOf(':')) {
            return "ip";
        }
        if (MD5.matcher(v).matches()) return "md5";
        if (SHA256.matcher(v).matches()) return "sha256";
        if (v.startsWith("http://") || v.startsWith("https://")) return "url";
        if (DOMAIN.matcher(v).matches()) return "domain";
        return null;
    }

    /** 判断 theHost 是否为 domain 的子域（后缀匹配，边界对齐） */
    public static boolean isSubDomain(String host, String domain) {
        String h = normalizeDomain(host);
        String d = normalizeDomain(domain);
        if (h == null || d == null || d.isEmpty()) return false;
        return h.equals(d) || h.endsWith("." + d);
    }
}
