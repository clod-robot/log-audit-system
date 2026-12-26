package com.audit.security;

import okhttp3.Headers;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.Dns;

import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * 防 DNS rebinding 的安全出站 HTTP 客户端。
 *
 * <p><b>问题：</b>传统写法先 {@code OutboundUrlGuard.assertAllowed(url)} 校验一次域名解析结果，
 * 再把域名交给 HTTP 客户端自己解析并连接。攻击者控制 DNS（TTL=0）时，校验时返回公网 IP、
 * 连接时返回 127.0.0.1，形成 TOCTOU 窗口，绕过 SSRF 防护。</p>
 *
 * <p><b>方案：</b>给 OkHttp 注入自定义 {@link Dns}。该解析器解析出的每个 IP 都必须通过
 * {@link OutboundUrlGuard#isForbidden(InetAddress)} 校验，OkHttp 最终连接的正是这批已校验 IP，
 * 不存在「校验一批、连接另一批」的二次解析。TLS 的 SNI 与证书校验仍使用 URL 中的原域名，
 * 因此云 API 签名、Host 头、证书校验均不受影响。</p>
 *
 * <p>该类为告警通知、响应联动、云 OpenAPI 三类出站调用的统一安全底座。</p>
 */
public final class SsrfSafeHttpClient {

    private static final MediaType JSON = MediaType.parse("application/json; charset=utf-8");

    /** SEC-06：出站响应体默认上限（字节），防止恶意/异常大响应打爆堆内存 */
    public static final int DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024;

    /** 从系统属性读取响应上限（便于运维调优；非法值回退默认值） */
    private static int configuredMaxResponseBytes() {
        try {
            int v = Integer.parseInt(System.getProperty("audit.outbound.max-response-bytes",
                    String.valueOf(DEFAULT_MAX_RESPONSE_BYTES)));
            return v > 0 ? v : DEFAULT_MAX_RESPONSE_BYTES;
        } catch (Exception e) {
            return DEFAULT_MAX_RESPONSE_BYTES;
        }
    }

    /**
     * 带安全校验的 DNS 解析器：OkHttp 建连前调用，返回的 IP 即为实际连接目标。
     * 任何被禁止的解析结果都会抛 UnknownHostException，整次请求 fail-closed。
     */
    static final Dns GUARDED_DNS = hostname -> {
        final InetAddress[] addresses;
        try {
            addresses = InetAddress.getAllByName(hostname);
        } catch (Exception e) {
            throw new UnknownHostException("主机无法解析: " + hostname);
        }
        if (addresses.length == 0) {
            throw new UnknownHostException("主机无可用地址: " + hostname);
        }
        List<InetAddress> safe = new ArrayList<>(addresses.length);
        for (InetAddress addr : addresses) {
            if (OutboundUrlGuard.isForbidden(addr)) {
                throw new UnknownHostException(
                        "禁止访问的地址: " + hostname + " -> " + addr.getHostAddress());
            }
            safe.add(addr);
        }
        return safe;
    };

    private static final OkHttpClient BASE_CLIENT = new OkHttpClient.Builder()
            .dns(GUARDED_DNS)
            .followRedirects(false)          // 禁止 HTTP 重定向，避免被引导到内网
            .followSslRedirects(false)       // 禁止 HTTP->HTTPS 跨协议重定向
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .writeTimeout(20, TimeUnit.SECONDS)
            .retryOnConnectionFailure(false)
            .build();

    private SsrfSafeHttpClient() {
    }

    /** 出站响应：状态码 + 响应体（响应体已按 UTF-8 解码并关闭） */
    public record HttpResult(int statusCode, String body) {
    }

    /**
     * 发起安全出站请求。
     *
     * @param url      目标地址（必须 http/https）
     * @param method   HTTP 方法（GET/POST/PUT/DELETE 等）
     * @param body     请求体（GET/HEAD 忽略；其余方法为 null 时发送空体）
     * @param headers  自定义请求头，可为 null
     * @param timeoutMs 单次调用超时（毫秒），<=0 时使用客户端默认值
     */
    public static HttpResult request(String url, String method, String body,
                                     Map<String, String> headers, int timeoutMs) {
        return request(url, method, body, headers, timeoutMs, configuredMaxResponseBytes());
    }

    /**
     * 发起安全出站请求（显式指定响应体上限）。
     *
     * @param maxResponseBytes 响应体最大字节数；超出立即中止并抛错（fail-closed）
     */
    public static HttpResult request(String url, String method, String body,
                                     Map<String, String> headers, int timeoutMs, int maxResponseBytes) {
        int limit = maxResponseBytes > 0 ? maxResponseBytes : configuredMaxResponseBytes();
        // 前置校验：scheme / userinfo / host 语法。IP 安全性由 GUARDED_DNS 在建连时最终把关。
        OutboundUrlGuard.assertAllowed(url);
        String m = (method == null || method.isBlank()) ? "GET" : method.trim().toUpperCase();

        RequestBody rb = null;
        if (!"GET".equals(m) && !"HEAD".equals(m)) {
            rb = RequestBody.create(body == null ? "" : body, JSON);
        }

        Request.Builder b = new Request.Builder().url(url);
        if (headers != null) {
            Headers.Builder hb = new Headers.Builder();
            headers.forEach((k, v) -> {
                if (k != null && v != null) hb.add(k, v);
            });
            b.headers(hb.build());
        }
        if ("GET".equals(m)) {
            b.get();
        } else if ("HEAD".equals(m)) {
            b.head();
        } else {
            b.method(m, rb);
        }

        OkHttpClient client = (timeoutMs > 0)
                ? BASE_CLIENT.newBuilder().callTimeout(timeoutMs, TimeUnit.MILLISECONDS).build()
                : BASE_CLIENT;

        try (Response resp = client.newCall(b.build()).execute()) {
            String respBody = "";
            if (resp.body() != null) {
                // 有界读取：最多读取 limit+1 字节，超出即判定超限，避免无限读取耗尽堆内存
                byte[] data;
                try (java.io.InputStream in = resp.body().byteStream()) {
                    data = in.readNBytes(limit + 1);
                }
                if (data.length > limit) {
                    throw new IllegalStateException("安全出站响应体超过上限: " + limit + " 字节");
                }
                respBody = new String(data, java.nio.charset.StandardCharsets.UTF_8);
            }
            return new HttpResult(resp.code(), respBody);
        } catch (IOException e) {
            throw new IllegalStateException("安全出站请求失败: " + e.getMessage(), e);
        }
    }

    /** 便捷 GET */
    public static String get(String url, Map<String, String> headers, int timeoutMs) {
        return request(url, "GET", null, headers, timeoutMs).body();
    }

    /** 便捷 POST（JSON），失败时按 {@code require2xx} 语义由调用方判断状态码 */
    public static HttpResult post(String url, String body, Map<String, String> headers, int timeoutMs) {
        return request(url, "POST", body, headers, timeoutMs);
    }
}
