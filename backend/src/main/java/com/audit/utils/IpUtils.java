package com.audit.utils;

import java.net.InetAddress;
import java.util.Collection;
import java.util.regex.Pattern;

/**
 * IP 地址工具：严格匹配（精确 IP 与 CIDR 网段），用于可信代理判定与 Syslog 白名单。
 * <p>
 * 历史实现使用字符串前缀匹配（如 "10.0.1"），会把 10.0.10.5 / 10.0.123.4 误判为
 * 白名单来源，等同于白名单绕过。此处改为按地址位比较。
 */
public final class IpUtils {

    private static final Pattern IPV4 = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$");

    private IpUtils() {
    }

    /** 去除空白、IPv6 方括号与 zone id */
    public static String normalize(String ip) {
        if (ip == null) {
            return "";
        }
        String s = ip.trim();
        if (s.startsWith("[") && s.endsWith("]")) {
            s = s.substring(1, s.length() - 1);
        }
        int zone = s.indexOf('%');
        if (zone > 0) {
            s = s.substring(0, zone);
        }
        return s;
    }

    public static boolean isIpLiteral(String ip) {
        String s = normalize(ip);
        if (s.isEmpty()) {
            return false;
        }
        if (IPV4.matcher(s).matches()) {
            return true;
        }
        // IPv6 字面量至少包含一个冒号，且只允许十六进制、冒号与点
        return s.indexOf(':') > 0 && s.matches("^[0-9a-fA-F:.]+$");
    }

    /** 判断 ip 是否命中 pattern（精确 IP 或 CIDR） */
    public static boolean matches(String ip, String pattern) {
        if (pattern == null || pattern.isBlank()) {
            return false;
        }
        String candidate = normalize(ip);
        if (!isIpLiteral(candidate)) {
            return false;
        }
        String p = normalize(pattern);
        int slash = p.indexOf('/');
        try {
            InetAddress address = InetAddress.getByName(candidate);
            if (slash < 0) {
                return isIpLiteral(p) && address.equals(InetAddress.getByName(p));
            }
            String network = p.substring(0, slash);
            int prefix = Integer.parseInt(p.substring(slash + 1));
            if (!isIpLiteral(network)) {
                return false;
            }
            byte[] addr = address.getAddress();
            byte[] net = InetAddress.getByName(network).getAddress();
            if (addr.length != net.length || prefix < 0 || prefix > addr.length * 8) {
                return false;
            }
            int fullBytes = prefix / 8;
            int remainingBits = prefix % 8;
            for (int i = 0; i < fullBytes; i++) {
                if (addr[i] != net[i]) {
                    return false;
                }
            }
            if (remainingBits == 0) {
                return true;
            }
            // 注意：byte 取值为有符号，必须先 & 0xFF 再按掩码比较；
            // 掩码本身也要 & 0xFF，否则非 8 整除前缀（如 /25）会连同符号扩展位一起比较而误判。
            int mask = (0xFF << (8 - remainingBits)) & 0xFF;
            return (addr[fullBytes] & mask) == (net[fullBytes] & mask);
        } catch (Exception e) {
            return false;
        }
    }

    /** 判断 ip 是否命中任意一个精确 IP / CIDR */
    public static boolean inAny(Collection<String> patterns, String ip) {
        if (patterns == null || patterns.isEmpty()) {
            return false;
        }
        for (String p : patterns) {
            if (matches(ip, p)) {
                return true;
            }
        }
        return false;
    }
}
