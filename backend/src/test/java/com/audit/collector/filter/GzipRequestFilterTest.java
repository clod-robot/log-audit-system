package com.audit.collector.filter;

import jakarta.servlet.ServletRequest;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.zip.GZIPOutputStream;

import static org.junit.jupiter.api.Assertions.*;

/** HTTP 接入 gzip 解压：仅对 /api/ingest/http 生效，解压后仍受控制器长度上限约束。 */
class GzipRequestFilterTest {

    private static byte[] gzip(String text) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(out)) {
            gz.write(text.getBytes(StandardCharsets.UTF_8));
        }
        return out.toByteArray();
    }

    @Test
    void decompressesGzipBodyForIngestEndpoint() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/ingest/http");
        req.addHeader("Content-Encoding", "gzip");
        req.setContent(gzip("line1\nline2"));
        MockFilterChain chain = new MockFilterChain();
        new GzipRequestFilter().doFilter(req, new MockHttpServletResponse(), chain);
        ServletRequest wrapped = chain.getRequest();
        assertNotNull(wrapped);
        assertEquals("line1\nline2", new String(wrapped.getInputStream().readAllBytes(), StandardCharsets.UTF_8));
        assertEquals(11, wrapped.getContentLength());
    }

    @Test
    void nonGzipRequestIsPassedThrough() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/ingest/http");
        req.setContent("plain".getBytes(StandardCharsets.UTF_8));
        MockFilterChain chain = new MockFilterChain();
        new GzipRequestFilter().doFilter(req, new MockHttpServletResponse(), chain);
        assertSame(req, chain.getRequest());
    }
}
