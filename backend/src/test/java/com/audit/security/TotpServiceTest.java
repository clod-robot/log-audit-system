package com.audit.security;

import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/**
 * TOTP 双因素算法单元测试。
 *
 * <p>核心正确性用 RFC 6238 附录 B 官方标准向量验证（8 位码），
 * 确保 HMAC-SHA1 + 动态截断实现与 Google/MS Authenticator 完全兼容。</p>
 */
class TotpServiceTest {

    private final TotpService svc = new TotpService();

    /** RFC 6238 Appendix B 标准密钥 ASCII "12345678901234567890" 的 Base32 形式 */
    private static final String RFC_KEY = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    @Test
    void rfc6238_standardVectors_sha1() {
        // HMAC-SHA1，8 位动态码；counter = T / 30
        long[][] vectors = {
                {59L,          94287082},
                {1111111109L,  7081804},
                {1111111111L,  14050471},
                {1234567890L,  89005924},
                {2000000000L,  69279037},
                {20000000000L, 65353130},
        };
        for (long[] v : vectors) {
            long counter = v[0] / TotpService.STEP_SECONDS;
            String code = TotpService.codeForStep(RFC_KEY, counter, 8);
            assertEquals(String.format("%08d", v[1]), code,
                    "RFC 6238 向量不匹配: T=" + v[0]);
        }
    }

    @Test
    void generateSecret_isBase32And160bit() {
        String secret = svc.generateSecret();
        assertTrue(secret.matches("[A-Z2-7]+"), "密钥应为大写 Base32");
        assertTrue(secret.length() >= 32, "160bit 密钥 Base32 至少 32 字符");
        assertNotEquals(secret, svc.generateSecret(), "两次生成不应相同");
    }

    @Test
    void verify_acceptsCorrectCodeWithinDrift() {
        String secret = svc.generateSecret();
        long now = 1_700_000_000_000L;
        String code = TotpService.codeForStep(secret, now / 1000 / TotpService.STEP_SECONDS, 6);
        // 当前时刻
        assertNotNull(svc.verify(secret, code, now));
        // ±1 步容忍（时钟漂移 ±30s）
        assertNotNull(svc.verify(secret, code, now + 30_000L));
        assertNotNull(svc.verify(secret, code, now - 30_000L));
    }

    @Test
    void verify_rejectsWrongCodeAndMalformed() {
        String secret = svc.generateSecret();
        long now = 1_700_000_000_000L;
        assertNull(svc.verify(secret, "abc", now), "非数字动态码应拒绝");
        assertNull(svc.verify(secret, "12345", now), "位数不足应拒绝");
        assertNull(svc.verify("NOT-A-KEY", "123456", now), "非法 Base32 密钥应拒绝");
    }

    @Test
    void consume_preventsReplayWithinWindow() {
        String secret = svc.generateSecret();
        long now = 1_700_000_000_000L;
        String code = TotpService.codeForStep(secret, now / 1000 / TotpService.STEP_SECONDS, 6);
        Set<Long> used = new HashSet<>();
        assertTrue(svc.consume(secret, code, now, used), "首次使用应通过");
        assertFalse(svc.consume(secret, code, now, used), "同一码重放应拒绝");
    }

    @Test
    void recoveryCode_hashAndCount() {
        Set<String> codes = svc.generateRecoveryCodes();
        assertEquals(TotpService.RECOVERY_CODE_COUNT, codes.size());
        for (String c : codes) {
            assertTrue(c.matches("[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}"), "恢复码格式: " + c);
            String h = svc.hashRecoveryCode(c);
            assertNotNull(h);
            // 归一化后哈希一致（大小写/连字符不敏感）
            assertEquals(h, svc.hashRecoveryCode(c.toLowerCase().replace("-", "")));
        }
    }
}
