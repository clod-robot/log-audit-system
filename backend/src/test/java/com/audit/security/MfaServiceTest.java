package com.audit.security;

import com.audit.common.BusinessException;
import com.audit.entity.SysUser;
import com.audit.mapper.SysUserMapper;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/**
 * MfaService 业务闭环测试（Mock Mapper/Redis，不依赖外部中间件）。
 * 覆盖：绑定→启用→二次校验（动态码/恢复码）→解绑 与关键安全守卫。
 */
@ExtendWith(MockitoExtension.class)
class MfaServiceTest {

    @Mock private SysUserMapper userMapper;
    @Mock private StringRedisTemplate redis;
    @Mock private ValueOperations<String, String> valueOps;

    private MfaService svc;
    private final TotpService totp = new TotpService();
    private final ObjectMapper om = new ObjectMapper();

    private static final long UID = 1L;
    private static final String UNAME = "admin";

    @BeforeEach
    void setUp() {
        svc = new MfaService(totp, userMapper, om, redis);
        lenient().when(redis.opsForValue()).thenReturn(valueOps);
        lenient().when(valueOps.get(anyString())).thenReturn(null);
    }

    private SysUser enabledUser(String secret, String recoveryHash) {
        SysUser u = new SysUser();
        u.setId(UID); u.setUsername(UNAME); u.setStatus(1);
        u.setMfaEnabled(1); u.setMfaSecret(secret); u.setMfaRecoveryHash(recoveryHash);
        return u;
    }

    @Test
    void setup_generatesSecretAndRecoveryCodes_onDisabledUser() {
        SysUser u = new SysUser();
        u.setId(UID); u.setUsername(UNAME); u.setStatus(1); u.setMfaEnabled(0);
        when(userMapper.selectByUsername(UNAME)).thenReturn(u);

        Map<String, Object> data = svc.setup(UNAME, "LogAudit");
        assertNotNull(data.get("secret"));
        assertNotNull(data.get("provisioningUri"));
        @SuppressWarnings("unchecked")
        List<String> codes = (List<String>) data.get("recoveryCodes");
        assertEquals(TotpService.RECOVERY_CODE_COUNT, codes.size());
        // 落库时保持未启用(0)，待动态码确认后再启用
        verify(userMapper).updateMfa(eq(UID), eq(0), anyString(), anyString());
    }

    @Test
    void setup_rejected_whenAlreadyEnabled() {
        when(userMapper.selectByUsername(UNAME)).thenReturn(enabledUser("S", "[]"));
        BusinessException ex = assertThrows(BusinessException.class,
                () -> svc.setup(UNAME, "LogAudit"));
        assertTrue(ex.getMessage().contains("已启用"));
        verify(userMapper, never()).updateMfa(anyLong(), any(), any(), any());
    }

    @Test
    void enable_requiresValidTotpCode() {
        SysUser u = new SysUser();
        u.setId(UID); u.setUsername(UNAME); u.setStatus(1);
        u.setMfaEnabled(0); u.setMfaSecret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        when(userMapper.selectMfaByUsername(UNAME)).thenReturn(u);

        // 错误动态码应拒绝，且不更新为启用
        assertThrows(BusinessException.class, () -> svc.enable(UNAME, "000000"));
        verify(userMapper, never()).updateMfa(anyLong(), eq(1), anyString(), anyString());

        // 正确动态码 → 启用
        long step = System.currentTimeMillis() / 1000 / TotpService.STEP_SECONDS;
        String code = TotpService.codeForStep(u.getMfaSecret(), step, TotpService.CODE_DIGITS);
        svc.enable(UNAME, code);
        verify(userMapper).updateMfa(eq(UID), eq(1), eq(u.getMfaSecret()), eq(u.getMfaRecoveryHash()));
    }

    @Test
    void verifyForLogin_acceptsValidCode() {
        String secret = totp.generateSecret();
        when(userMapper.selectMfaByUsername(UNAME)).thenReturn(enabledUser(secret, "[]"));
        long step = System.currentTimeMillis() / 1000 / TotpService.STEP_SECONDS;
        String code = TotpService.codeForStep(secret, step, TotpService.CODE_DIGITS);
        assertDoesNotThrow(() -> svc.verifyForLogin(UNAME, code));
    }

    @Test
    void verifyForLogin_rejectsWrongCode_andIncrementsFail() {
        String secret = totp.generateSecret();
        when(userMapper.selectMfaByUsername(UNAME)).thenReturn(enabledUser(secret, "[]"));
        when(valueOps.increment(anyString())).thenReturn(1L);
        BusinessException ex = assertThrows(BusinessException.class,
                () -> svc.verifyForLogin(UNAME, "000000"));
        assertTrue(ex.getMessage().contains("剩余"));
    }

    @Test
    void disable_withRecoveryCode_clearsAll() {
        String secret = totp.generateSecret();
        String raw = "AAAA-BBBB-CCCC";
        String hash = totp.hashRecoveryCode(raw);
        when(userMapper.selectMfaByUsername(UNAME)).thenReturn(enabledUser(secret, "[\"" + hash + "\"]"));
        when(userMapper.updateRecoveryHash(eq(UID), eq(hash))).thenReturn(1);

        svc.disable(UNAME, raw);
        verify(userMapper).updateMfa(eq(UID), eq(0), isNull(), isNull());
    }

    @Test
    void verifyForLogin_recoveryCode_consumesAtomically() {
        String secret = totp.generateSecret();
        String raw = "DDDD-EEEE-FFFF";
        String hash = totp.hashRecoveryCode(raw);
        when(userMapper.selectMfaByUsername(UNAME)).thenReturn(enabledUser(secret, "[\"" + hash + "\"]"));
        when(userMapper.updateRecoveryHash(eq(UID), eq(hash))).thenReturn(1);

        assertDoesNotThrow(() -> svc.verifyForLogin(UNAME, raw));
        ArgumentCaptor<String> hashCap = ArgumentCaptor.forClass(String.class);
        verify(userMapper).updateRecoveryHash(eq(UID), hashCap.capture());
        assertEquals(hash, hashCap.getValue());
    }

    @Test
    void verifyForLogin_redisUnavailable_locksLocallyAfterMaxAttempts() {
        String username = "redis-down-user";
        String secret = totp.generateSecret();
        SysUser u = enabledUser(secret, "[]");
        u.setUsername(username);
        when(userMapper.selectMfaByUsername(username)).thenReturn(u);
        when(valueOps.increment(anyString())).thenThrow(new RuntimeException("redis down"));
        when(valueOps.get(anyString())).thenThrow(new RuntimeException("redis down"));

        for (int i = 0; i < 5; i++) {
            BusinessException ex = assertThrows(BusinessException.class,
                    () -> svc.verifyForLogin(username, "000000"));
            assertTrue(ex.getMessage().contains("剩余"));
        }
        // 第 6 次必须在进入校验前就被本地锁定计数拦截，不能 fail-open 继续尝试
        BusinessException locked = assertThrows(BusinessException.class,
                () -> svc.verifyForLogin(username, "000000"));
        assertTrue(locked.getMessage().contains("次数过多"));
    }

    @Test
    void status_reportsEnabledAndRemainingRecovery() {
        String secret = totp.generateSecret();
        String hash = totp.hashRecoveryCode("GGGG-HHHH-IIII");
        when(userMapper.selectMfaByUsername(UNAME)).thenReturn(enabledUser(secret, "[\"" + hash + "\"]"));

        Map<String, Object> st = svc.status(UNAME);
        assertEquals(true, st.get("enabled"));
        assertEquals(1, st.get("recoveryRemaining"));
        assertFalse(st.containsKey("secret"), "状态接口绝不能下发票据密钥");
        assertFalse(st.containsKey("mfaSecret"));
    }
}
