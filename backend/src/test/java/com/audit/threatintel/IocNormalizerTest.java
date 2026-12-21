package com.audit.threatintel;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** IOC 归一化与类型识别测试（匹配正确性的基础） */
class IocNormalizerTest {

    @Test
    void normalizesCaseAndWhitespace() {
        assertEquals("evil.example.com", IocNormalizer.normalize("  EVIL.Example.COM  "));
        assertEquals("abc", IocNormalizer.normalize("'abc'")); // 单引号包裹去除
    }

    @Test
    void normalizesDomainFromUrl() {
        assertEquals("evil.example.com", IocNormalizer.normalizeDomain("  https://EVIL.Example.COM:8443/path?q=1 "));
        assertEquals("a.b.com", IocNormalizer.normalizeDomain(".a.b.com."));
    }

    @Test
    void detectsTypes() {
        assertEquals("ip", IocNormalizer.detectType("192.168.1.1"));
        assertEquals("md5", IocNormalizer.detectType("d41d8cd98f00b204e9800998ecf8427e"));
        assertEquals("sha256", IocNormalizer.detectType("a".repeat(64)));
        assertEquals("url", IocNormalizer.detectType("https://evil.com/x"));
        assertEquals("domain", IocNormalizer.detectType("evil.com"));
        assertNull(IocNormalizer.detectType("not a valid ioc"));
    }

    @Test
    void subDomainBoundaryAligned() {
        assertTrue(IocNormalizer.isSubDomain("sub.evil.com", "evil.com"));
        assertTrue(IocNormalizer.isSubDomain("evil.com", "evil.com"));
        assertFalse(IocNormalizer.isSubDomain("notevil.com", "evil.com"));
        assertFalse(IocNormalizer.isSubDomain("evil.com.cn", "evil.com"));
    }

    @Test
    void hostFromUrl() {
        assertEquals("evil.com", IocNormalizer.hostFromUrl("https://evil.com/a/b"));
        assertNull(IocNormalizer.hostFromUrl("not-a-url"));
    }
}
