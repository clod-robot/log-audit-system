package com.audit.security;

import okhttp3.Dns;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.UnknownHostException;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 回归测试：出站 HTTP 安全护栏必须拒绝 SSRF / DNS rebinding 场景。
 *
 * <p>核心不变量：安全 DNS 解析器返回的每个 IP 都必须是「可连接且非禁止」的地址。
 * 只要有一个解析结果是回环/元数据等禁止地址，就 fail-closed 抛异常，
 * 从而杜绝「校验时正常 IP、连接时 rebinding 到内网」的 TOCTOU 窗口。</p>
 */
class SsrfSafeHttpClientTest {

    @Test
    void guardRejectsLoopbackAndMetadataAddresses() throws Exception {
        assertTrue(OutboundUrlGuard.isForbidden(InetAddress.getByName("127.0.0.1")));
        assertTrue(OutboundUrlGuard.isForbidden(InetAddress.getByName("::1")));
        assertTrue(OutboundUrlGuard.isForbidden(InetAddress.getByName("169.254.169.254")));
        assertTrue(OutboundUrlGuard.isForbidden(InetAddress.getByName("0.0.0.0")));
        assertTrue(OutboundUrlGuard.isForbidden(InetAddress.getByName("224.0.0.1")));
    }

    @Test
    void guardAllowsNormalPublicAndPrivateAddresses() throws Exception {
        assertFalse(OutboundUrlGuard.isForbidden(InetAddress.getByName("8.8.8.8")));
        // 内网 RFC1918 webhook 回调在本系统允许
        assertFalse(OutboundUrlGuard.isForbidden(InetAddress.getByName("192.168.1.10")));
        assertFalse(OutboundUrlGuard.isForbidden(InetAddress.getByName("10.0.0.5")));
    }

    @Test
    void urlGuardRejectsUserInfoAndNonHttpScheme() {
        assertThrows(IllegalArgumentException.class,
                () -> OutboundUrlGuard.assertAllowed("http://user:pass@example.com/hook"));
        assertThrows(IllegalArgumentException.class,
                () -> OutboundUrlGuard.assertAllowed("file:///etc/passwd"));
        assertThrows(IllegalArgumentException.class,
                () -> OutboundUrlGuard.assertAllowed("gopher://169.254.169.254/"));
    }

    @Test
    void urlGuardRejectsLiteralLocalhost() {
        assertThrows(IllegalArgumentException.class,
                () -> OutboundUrlGuard.assertAllowed("http://localhost:8080/admin"));
        assertThrows(IllegalArgumentException.class,
                () -> OutboundUrlGuard.assertAllowed("http://127.0.0.1:6379/"));
    }

    @Test
    void guardedDnsFailsClosedOnLoopbackHostname() {
        Dns dns = SsrfSafeHttpClient.GUARDED_DNS;
        // localhost 解析到 127.0.0.1 / ::1，必须被安全 DNS 解析器拒绝
        assertThrows(UnknownHostException.class, () -> dns.lookup("localhost"));
    }
}
