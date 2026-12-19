package com.audit.collector.cloud;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Map;

/**
 * 云 OpenAPI HTTP 基础设施：签名原语（HMAC/SHA256/百分号编码）与带超时的请求封装。
 * 不依赖各家 SDK，便于在离线/专有云环境按 Endpoint 直连。
 */
public final class CloudHttp {

    private static final DateTimeFormatter RFC1123 =
            DateTimeFormatter.ofPattern("EEE, dd MMM yyyy HH:mm:ss 'GMT'", java.util.Locale.US);

    private CloudHttp() {
    }

    public static String get(String url, Map<String, String> headers) {
        // 走安全出站客户端：自定义 DNS 解析器防 DNS rebinding（SSRF），保留 20s 超时语义
        return require2xx(com.audit.security.SsrfSafeHttpClient.request(url, "GET", null, headers, 20_000));
    }

    public static String post(String url, String body, Map<String, String> headers) {
        return require2xx(com.audit.security.SsrfSafeHttpClient.post(url, body, headers, 20_000));
    }

    private static String require2xx(com.audit.security.SsrfSafeHttpClient.HttpResult resp) {
        int status = resp.statusCode();
        String body = resp.body() == null ? "" : resp.body();
        if (status >= 400) {
            throw new IllegalStateException("云 API 返回 " + status + ": "
                    + (body.length() > 400 ? body.substring(0, 400) : body));
        }
        return body;
    }

    /** RFC3986 百分号编码（阿里云/华为云规范：空格为 %20，~ 不转义） */
    public static String percentEncode(String value) {
        if (value == null) {
            return "";
        }
        return URLEncoder.encode(value, StandardCharsets.UTF_8)
                .replace("+", "%20").replace("*", "%2A").replace("%7E", "~");
    }

    public static byte[] hmacSha1(byte[] key, String data) {
        try {
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA1");
            mac.init(new javax.crypto.spec.SecretKeySpec(key, "HmacSHA1"));
            return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException("HMAC-SHA1 计算失败", e);
        }
    }

    public static byte[] hmacSha256(byte[] key, String data) {
        try {
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(new javax.crypto.spec.SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException("HMAC-SHA256 计算失败", e);
        }
    }

    public static byte[] hmacSha256(byte[] key, byte[] data) {
        try {
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(new javax.crypto.spec.SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (Exception e) {
            throw new IllegalStateException("HMAC-SHA256 计算失败", e);
        }
    }

    public static String sha256Hex(String data) {
        return hex(sha256(data.getBytes(StandardCharsets.UTF_8)));
    }

    public static String sha256Hex(byte[] data) {
        return hex(sha256(data));
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 计算失败", e);
        }
    }

    public static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    public static String base64(byte[] bytes) {
        return java.util.Base64.getEncoder().encodeToString(bytes);
    }

    /** 阿里云 RPC 签名时间戳（UTC ISO8601） */
    public static String aliyunTimestamp() {
        return ZonedDateTime.now(ZoneOffset.UTC).format(DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'"));
    }

    /** OpenStack/华为云 X-Sdk-Date */
    public static String sdkDate() {
        return ZonedDateTime.now(ZoneOffset.UTC).format(DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'"));
    }

    /** RFC1123（OSS/SLS/COS 等 REST 风格接口） */
    public static String rfc1123() {
        return ZonedDateTime.now(ZoneOffset.UTC).format(RFC1123);
    }

    /** COS 签名用 UTC 日期 yyyyMMdd */
    public static String utcDate() {
        return ZonedDateTime.now(ZoneOffset.UTC).format(DateTimeFormatter.ofPattern("yyyyMMdd"));
    }

    public static long nowSeconds() {
        return System.currentTimeMillis() / 1000;
    }
}
