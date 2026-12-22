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
 * HTTP 接入 gzip 解压过滤器：仅处理 {@code /api/ingest/http} 且 {@code Content-Encoding: gzip}。
 *
 * <p>解压在过滤器层完成，控制器仍按普通字符串读取；解压后长度上限仍由控制器校验。
 * 这里额外做有界读取（上限 +1 字节），防止压缩炸弹把解压缓冲撑爆。</p>
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class GzipRequestFilter extends OncePerRequestFilter {

    private static final int MAX_DECOMPRESSED = 2 * 1024 * 1024 + 1;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        String encoding = request.getHeader("Content-Encoding");
        if (!request.getRequestURI().endsWith("/api/ingest/http")
                || encoding == null || !encoding.trim().equalsIgnoreCase("gzip")) {
            chain.doFilter(request, response);
            return;
        }
        try {
            ByteArrayOutputStream sink = new ByteArrayOutputStream();
            byte[] chunk = new byte[8192];
            try (InputStream in = new GZIPInputStream(request.getInputStream())) {
                int n;
                while ((n = in.read(chunk)) != -1 && sink.size() < MAX_DECOMPRESSED) {
                    sink.write(chunk, 0, Math.min(n, MAX_DECOMPRESSED - sink.size()));
                }
            }
            chain.doFilter(new GzipRequestWrapper(request, sink.toByteArray()), response);
        } catch (IOException e) {
            response.sendError(HttpServletResponse.SC_BAD_REQUEST, "gzip 请求体解压失败");
        }
    }

    private static final class GzipRequestWrapper extends HttpServletRequestWrapper {

        private final byte[] body;

        private GzipRequestWrapper(HttpServletRequest request, byte[] body) {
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
