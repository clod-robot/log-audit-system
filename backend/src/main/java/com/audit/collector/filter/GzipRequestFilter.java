package com.audit.collector.filter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.zip.GZIPInputStream;

/**
 * 接入通道请求体有界过滤器（SEC-05）。
 *
 * <p>在进入控制器 / 鉴权 / JSON 解析之前，对 {@code /api/ingest/http}、{@code /api/agent/logs}、
 * {@code /api/agent/register} 的请求体做有界读取：优先校验 Content-Length，再按流式读取
 * 最多 limit+1 字节（覆盖 chunked 传输）；超限直接返回 HTTP 413 + JSON 错误体，
 * 绝不把超大请求体读入内存或交给后续反序列化。</p>
 *
 * <p>{@code /api/ingest/http} 且 {@code Content-Encoding: gzip} 时，在过滤器层有界解压，
 * 防止压缩炸弹把解压缓冲撑爆；解压后长度上限仍由控制器兜底校验。</p>
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class GzipRequestFilter extends OncePerRequestFilter {

    /** HTTP 接入原始/解压后上限 */
    public static final int MAX_INGEST_BYTES = 2 * 1024 * 1024;
    /** Agent 上报原始请求体上限 */
    public static final int MAX_AGENT_LOG_BYTES = 5 * 1024 * 1024;
    /** Agent 注册原始请求体上限 */
    public static final int MAX_AGENT_REGISTER_BYTES = 64 * 1024;

    private static final int MAX_DECOMPRESSED = MAX_INGEST_BYTES + 1;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        String uri = request.getRequestURI();
        boolean ingest = uri != null && uri.endsWith("/api/ingest/http");
        boolean agentLogs = uri != null && uri.endsWith("/api/agent/logs");
        boolean agentRegister = uri != null && uri.endsWith("/api/agent/register");
        if (!"POST".equalsIgnoreCase(request.getMethod()) || (!ingest && !agentLogs && !agentRegister)) {
            chain.doFilter(request, response);
            return;
        }
        int max = ingest ? MAX_INGEST_BYTES : (agentLogs ? MAX_AGENT_LOG_BYTES : MAX_AGENT_REGISTER_BYTES);

        long declared = request.getContentLengthLong();
        if (declared > max) {
            rejectTooLarge(response, max);
            return;
        }

        byte[] raw;
        try {
            raw = readBounded(request.getInputStream(), max);
        } catch (IOException e) {
            rejectBadRequest(response, "请求体读取失败");
            return;
        }
        if (raw == null) {
            rejectTooLarge(response, max);
            return;
        }

        byte[] body = raw;
        String encoding = request.getHeader("Content-Encoding");
        if (ingest && encoding != null && encoding.trim().equalsIgnoreCase("gzip")) {
            try {
                body = gunzipBounded(raw, MAX_DECOMPRESSED);
            } catch (IOException e) {
                rejectBadRequest(response, "gzip 请求体解压失败");
                return;
            }
            if (body == null) {
                rejectTooLarge(response, MAX_INGEST_BYTES);
                return;
            }
        }
        chain.doFilter(new CachedBodyRequestWrapper(request, body), response);
    }

    /** 读取最多 limit 字节；超出返回 null（不把超限内容留在内存） */
    private static byte[] readBounded(InputStream in, int limit) throws IOException {
        if (in == null) {
            return new byte[0];
        }
        byte[] data = in.readNBytes(limit + 1);
        if (data.length > limit) {
            return null;
        }
        return data;
    }

    /** 有界解压；解压结果超过 limit 返回 null */
    private static byte[] gunzipBounded(byte[] raw, int limit) throws IOException {
        ByteArrayOutputStream sink = new ByteArrayOutputStream(Math.min(raw.length * 2, 8192));
        byte[] chunk = new byte[8192];
        try (InputStream in = new GZIPInputStream(new ByteArrayInputStream(raw))) {
            int n;
            while ((n = in.read(chunk)) != -1) {
                if (sink.size() + n > limit) {
                    return null;
                }
                sink.write(chunk, 0, n);
            }
        }
        return sink.toByteArray();
    }

    private static void rejectTooLarge(HttpServletResponse response, int max) throws IOException {
        response.setStatus(HttpServletResponse.SC_REQUEST_ENTITY_TOO_LARGE);
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write("{\"code\":413,\"message\":\"请求体超过上限：" + max + " 字节\"}");
    }

    private static void rejectBadRequest(HttpServletResponse response, String msg) throws IOException {
        response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write("{\"code\":400,\"message\":\"" + msg + "\"}");
    }

    private static final class CachedBodyRequestWrapper extends HttpServletRequestWrapper {

        private final byte[] body;

        private CachedBodyRequestWrapper(HttpServletRequest request, byte[] body) {
            super(request);
            this.body = body;
        }

        @Override
        public ServletInputStream getInputStream() {
            ByteArrayInputStream in = new ByteArrayInputStream(body);
            return new ServletInputStream() {
                @Override
                public boolean isFinished() {
                    return in.available() == 0;
                }

                @Override
                public boolean isReady() {
                    return true;
                }

                @Override
                public void setReadListener(ReadListener listener) {
                    // 不支持异步读取；本过滤器只在同步 MVC 链路使用
                }

                @Override
                public int read() {
                    return in.read();
                }

                @Override
                public int read(byte[] b, int off, int len) {
                    return in.read(b, off, len);
                }
            };
        }

        @Override
        public int getContentLength() {
            return body.length;
        }

        @Override
        public long getContentLengthLong() {
            return body.length;
        }
    }
}
