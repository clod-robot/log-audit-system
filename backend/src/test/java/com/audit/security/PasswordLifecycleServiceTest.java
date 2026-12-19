package com.audit.security;

import com.audit.entity.SysUser;
import com.audit.gov.PasswordPolicyService;
import com.audit.mapper.SysUserMapper;
import com.audit.mapper.SysUserPasswordHistoryMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import java.time.LocalDateTime;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/**
 * 密码生命周期测试（Mock Mapper，不依赖数据库）。
 * 覆盖：过期/强制改密判定、原密码校验、策略校验、历史密码防复用、成功改密后吊销全部会话。
 */
@ExtendWith(MockitoExtension.class)
class PasswordLifecycleServiceTest {

    @Mock private SysUserMapper userMapper;
    @Mock private SysUserPasswordHistoryMapper historyMapper;
    @Mock private PasswordPolicyService policy;
    @Mock private TokenBlacklistService blacklist;

    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();
    private PasswordLifecycleService svc;

    private static final String UNAME = "admin";
    private final String oldRaw = "OldPass@12345";
    private final String newRaw = "NewPass@67890";
    private String oldHash;
    private SysUser user;

    @BeforeEach
    void setUp() {
        svc = new PasswordLifecycleService(userMapper, historyMapper, policy, encoder, blacklist);
        oldHash = encoder.encode(oldRaw);
        user = new SysUser();
        user.setId(1L);
        user.setUsername(UNAME);
        user.setStatus(1);
        user.setPassword(oldHash);
        user.setPasswordMustChange(0);
        user.setPasswordUpdateTime(LocalDateTime.now());
        lenient().when(policy.expireDays()).thenReturn(90);
        lenient().when(policy.historyCount()).thenReturn(5);
        lenient().when(policy.validate(anyString())).thenReturn(null);
    }

    @Test
    void mustChange_trueWhenFlagged() {
        user.setPasswordMustChange(1);
        assertTrue(svc.mustChangePassword(user));
    }

    @Test
    void mustChange_trueWhenExpired() {
        user.setPasswordUpdateTime(LocalDateTime.now().minusDays(91));
        assertTrue(svc.mustChangePassword(user));
    }

    @Test
    void mustChange_falseWhenRecentAndNotFlagged() {
        user.setPasswordUpdateTime(LocalDateTime.now().minusDays(10));
        assertFalse(svc.mustChangePassword(user));
    }

    @Test
    void mustChange_falseWhenExpiryDisabled() {
        when(policy.expireDays()).thenReturn(0);
        user.setPasswordUpdateTime(LocalDateTime.now().minusDays(9999));
        assertFalse(svc.mustChangePassword(user));
    }

    @Test
    void changePassword_rejectsWrongOldPassword() {
        when(userMapper.selectByUsername(UNAME)).thenReturn(user);
        String err = svc.changePassword(UNAME, "Wrong@11111", newRaw, true);
        assertEquals("原密码错误", err);
        verify(userMapper, never()).updatePassword(anyLong(), anyString(), anyInt(), any());
    }

    @Test
    void changePassword_rejectsSameAsCurrent() {
        when(userMapper.selectByUsername(UNAME)).thenReturn(user);
        String err = svc.changePassword(UNAME, oldRaw, oldRaw, true);
        assertTrue(err.contains("不能与原密码相同"));
        verify(userMapper, never()).updatePassword(anyLong(), anyString(), anyInt(), any());
    }

    @Test
    void changePassword_rejectsPolicyViolation() {
        when(userMapper.selectByUsername(UNAME)).thenReturn(user);
        when(policy.validate(newRaw)).thenReturn("密码必须包含特殊字符");
        String err = svc.changePassword(UNAME, oldRaw, newRaw, true);
        assertEquals("密码必须包含特殊字符", err);
        verify(userMapper, never()).updatePassword(anyLong(), anyString(), anyInt(), any());
    }

    @Test
    void changePassword_rejectsHistoryReuse() {
        String reused = "Reused@2024";
        when(userMapper.selectByUsername(UNAME)).thenReturn(user);
        when(historyMapper.selectRecentHashes(1L, 5)).thenReturn(List.of(encoder.encode(reused)));
        String err = svc.changePassword(UNAME, oldRaw, reused, true);
        assertTrue(err.contains("最近 5 次"));
        verify(userMapper, never()).updatePassword(anyLong(), anyString(), anyInt(), any());
        verify(blacklist, never()).revokeAllSessions(anyString(), anyString());
    }

    @Test
    void changePassword_success_updatesHistoryAndRevokesSessions() {
        when(userMapper.selectByUsername(UNAME)).thenReturn(user);
        when(historyMapper.selectRecentHashes(1L, 5)).thenReturn(List.of(encoder.encode("Earlier@2023")));

        String err = svc.changePassword(UNAME, oldRaw, newRaw, true);
        assertNull(err);

        ArgumentCaptor<String> hashCaptor = ArgumentCaptor.forClass(String.class);
        verify(userMapper).updatePassword(eq(1L), hashCaptor.capture(), eq(0), any(LocalDateTime.class));
        assertTrue(encoder.matches(newRaw, hashCaptor.getValue()), "落库应为新密码的 BCrypt 哈希");
        verify(historyMapper).insert(anyLong(), eq(1L), eq(oldHash), any(LocalDateTime.class));
        verify(historyMapper).trim(1L, 5);
        verify(blacklist).revokeAllSessions(UNAME, "用户修改密码");
    }

    @Test
    void changePassword_forceFlowSkipsOldPasswordCheck() {
        when(userMapper.selectByUsername(UNAME)).thenReturn(user);
        when(historyMapper.selectRecentHashes(1L, 5)).thenReturn(List.of());
        String err = svc.changePassword(UNAME, null, newRaw, false);
        assertNull(err);
        verify(userMapper).updatePassword(eq(1L), anyString(), eq(0), any(LocalDateTime.class));
        verify(blacklist).revokeAllSessions(UNAME, "用户修改密码");
    }

    @Test
    void markMustChange_setsFlagAndTime() {
        SysUser u = new SysUser();
        svc.markMustChange(u);
        assertEquals(1, u.getPasswordMustChange());
        assertNotNull(u.getPasswordUpdateTime());
    }
}
