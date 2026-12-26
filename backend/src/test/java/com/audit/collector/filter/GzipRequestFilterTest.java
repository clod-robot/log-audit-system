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

/** HTTP 接入请求体有界过滤器：gzip 有界解压、超限 413、非目标路径直通。 */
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
    void nonGzipIngestBodyIsBoundedAndCached() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/ingest/http");
        req.setContent("plain".getBytes(StandardCharsets.UTF_8));
        MockFilterChain chain = new MockFilterChain();
        new GzipRequestFilter().doFilter(req, new MockHttpServletResponse(), chain);
        assertEquals("plain", new String(chain.getRequest().getInputStream().readAllBytes(), StandardCharsets.UTF_8));
    }

    @Test
    void unrelatedPathIsPassedThroughUnchanged() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/auth/login");
        req.setContent("plain".getBytes(StandardCharsets.UTF_8));
        MockFilterChain chain = new MockFilterChain();
        new GzipRequestFilter().doFilter(req, new MockHttpServletResponse(), chain);
        assertSame(req, chain.getRequest());
    }

    @Test
    void oversizedIngestBodyRejectedWith413BeforeController() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/ingest/http");
        req.setContent(new byte[GzipRequestFilter.MAX_INGEST_BYTES + 10]);
        MockHttpServletResponse resp = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        new GzipRequestFilter().doFilter(req, resp, chain);
        assertEquals(413, resp.getStatus());
        assertNull(chain.getRequest(), "超限请求不得进入控制器链路");
        assertTrue(resp.getContentAsString().contains("413"));
    }

    @Test
    void oversizedAgentLogBodyRejectedWith413() throws Exception {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/agent/logs");
        req.setContent(new byte[GzipRequestFilter.MAX_AGENT_LOG_BYTES + 1]);
        MockHttpServletResponse resp = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        new GzipRequestFilter().doFilter(req, resp, chain);
        assertEquals(413, resp.getStatus());
        assertNull(chain.getRequest());
    }

    @Test
    void gzipBombRejectedWith413() throws Exception {
        byte[] big = new byte[GzipRequestFilter.MAX_INGEST_BYTES + 1024];
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(out)) {
            gz.write(big);
        }
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/ingest/http");
        req.addHeader("Content-Encoding", "gzip");
        req.setContent(out.toByteArray());
        MockHttpServletResponse resp = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        new GzipRequestFilter().doFilter(req, resp, chain);
        assertEquals(413, resp.getStatus());
        assertNull(chain.getRequest());
    }
}
