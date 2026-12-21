package com.audit.detection;

import com.audit.entity.AlertSuppression;
import com.audit.mapper.AlertSuppressionMapper;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

/** R2 误报治理：抑制规则校验、匹配（规则/实体/过期/停用）、累计计数、CRUD 后刷新快照 */
class AlertSuppressionServiceTest {

    private static AlertSuppression rule(Long ruleId, String ruleCode, String ip, String user, String asset,
                                         LocalDateTime expire, int enabled) {
        AlertSuppression s = new AlertSuppression();
        s.setId(1L);
        s.setName("noise");
        s.setRuleId(ruleId);
        s.setRuleCode(ruleCode);
        s.setSourceIp(ip);
        s.setUserName(user);
        s.setAssetName(asset);
        s.setExpireTime(expire);
        s.setEnabled(enabled);
        return s;
    }

    private static AlertSuppressionService withActive(AlertSuppression... rules) {
        AlertSuppressionMapper mapper = mock(AlertSuppressionMapper.class);
        AlertSuppressionService svc = new AlertSuppressionService(mapper);
        when(mapper.selectActive(any())).thenReturn(List.of(rules));
        svc.refresh();
        return svc;
    }

    @Test
    void matchesWhenAllConfiguredConstraintsMatch() {
        AlertSuppression r = rule(5L, "R-5", "10.0.0.1", "svc", "host-a",
                LocalDateTime.now().plusHours(1), 1);
        AlertSuppressionService svc = withActive(r);

        assertTrue(svc.isSuppressed(5L, "R-5", "10.0.0.1", "svc", "host-a"));
        assertFalse(svc.isSuppressed(6L, "R-6", "10.0.0.1", "svc", "host-a"), "ruleId 不匹配");
        assertFalse(svc.isSuppressed(5L, "R-5", "10.0.0.2", "svc", "host-a"), "源IP不匹配");
        assertFalse(svc.isSuppressed(5L, "R-5", "10.0.0.1", "root", "host-a"), "账号不匹配");
        assertFalse(svc.isSuppressed(5L, "R-5", "10.0.0.1", "svc", "host-b"), "资产不匹配");
    }

    @Test
    void partialConstraintsTreatUnsetFieldsAsWildcard() {
        AlertSuppression byRuleOnly = rule(null, "R-9", null, null, null, LocalDateTime.now().plusHours(1), 1);
        AlertSuppression byIpOnly = rule(null, null, "1.2.3.4", null, null, LocalDateTime.now().plusHours(1), 1);
        AlertSuppressionService svc = withActive(byRuleOnly, byIpOnly);

        assertTrue(svc.isSuppressed(123L, "R-9", "9.9.9.9", "any", "any-host"));
        assertFalse(svc.isSuppressed(123L, "R-8", "9.9.9.9", "any", "any-host"));
        assertTrue(svc.isSuppressed(123L, null, "1.2.3.4", "any", "any-host"));
        assertFalse(svc.isSuppressed(123L, null, "1.2.3.5", "any", "any-host"));
    }

    @Test
    void expiredOrDisabledRulesAreIgnoredAtMatchTime() {
        AlertSuppression expired = rule(1L, null, null, "bob", null, LocalDateTime.now().minusSeconds(1), 1);
        AlertSuppression disabled = rule(2L, null, null, "alice", null, LocalDateTime.now().plusHours(1), 0);
        AlertSuppressionService svc = withActive(expired, disabled);

        assertFalse(svc.isSuppressed(1L, null, null, "bob", null), "过期规则必须失效（即使仍在快照里）");
        assertFalse(svc.isSuppressed(2L, null, null, "alice", null), "停用规则不生效");
    }

    @Test
    void matchedRuleIncrementsSuppressedCounter() {
        AlertSuppressionMapper mapper = mock(AlertSuppressionMapper.class);
        AlertSuppression r = rule(1L, null, null, "bob", null, LocalDateTime.now().plusHours(1), 1);
        when(mapper.selectActive(any())).thenReturn(List.of(r));
        AlertSuppressionService svc = new AlertSuppressionService(mapper);
        svc.refresh();

        assertTrue(svc.isSuppressed(1L, null, null, "bob", null));
        verify(mapper).incrementSuppressed(1L);
    }

    @Test
    void emptySnapshotNeverSuppresses() {
        AlertSuppressionService svc = withActive();
        assertFalse(svc.isSuppressed(1L, "R", "1.1.1.1", "bob", "h"));
        assertEquals(0, svc.activeCount());
    }

    @Test
    void validationRequiresNameConditionAndFutureExpiry() {
        LocalDateTime future = LocalDateTime.now().plusHours(1);
        AlertSuppression noCond = rule(null, null, null, null, null, future, 1);
        noCond.setName("x");
        assertTrue(assertThrows(IllegalArgumentException.class,
                () -> AlertSuppressionService.normalizeAndValidate(noCond, true)).getMessage().contains("限定条件"));

        AlertSuppression noName = rule(null, null, "1.1.1.1", null, null, future, 1);
        noName.setName(" ");
        assertTrue(assertThrows(IllegalArgumentException.class,
                () -> AlertSuppressionService.normalizeAndValidate(noName, true)).getMessage().contains("名称"));

        AlertSuppression noExpire = rule(null, null, "1.1.1.1", null, null, null, 1);
        assertTrue(assertThrows(IllegalArgumentException.class,
                () -> AlertSuppressionService.normalizeAndValidate(noExpire, true)).getMessage().contains("过期时间"));

        AlertSuppression past = rule(null, null, "1.1.1.1", null, null, LocalDateTime.now().minusMinutes(1), 1);
        assertTrue(assertThrows(IllegalArgumentException.class,
                () -> AlertSuppressionService.normalizeAndValidate(past, true)).getMessage().contains("晚于当前时间"));

        AlertSuppression badEnabled = rule(null, null, "1.1.1.1", null, null, future, 2);
        assertTrue(assertThrows(IllegalArgumentException.class,
                () -> AlertSuppressionService.normalizeAndValidate(badEnabled, true)).getMessage().contains("enabled"));

        AlertSuppression ok = rule(null, " R-1 ", " 1.1.1.1 ", null, null, future, 1);
        ok.setName(" 名称 ");
        AlertSuppression norm = AlertSuppressionService.normalizeAndValidate(ok, true);
        assertEquals("名称", norm.getName());
        assertEquals("R-1", norm.getRuleCode(), "应 trim");
        assertEquals("1.1.1.1", norm.getSourceIp());
    }

    @Test
    void crudOperationsRefreshSnapshot() {
        AlertSuppressionMapper mapper = mock(AlertSuppressionMapper.class);
        AlertSuppressionService svc = new AlertSuppressionService(mapper);
        when(mapper.selectActive(any())).thenReturn(List.of());

        AlertSuppression in = rule(null, null, "1.1.1.1", null, null, LocalDateTime.now().plusHours(2), 1);
        in.setName("允许的扫描");
        AlertSuppression created = svc.create(in, "alice");
        assertEquals("alice", created.getCreatedBy());
        assertEquals(0L, created.getSuppressedCount());
        assertEquals(1, created.getEnabled());
        verify(mapper).insert(any(AlertSuppression.class));

        AlertSuppression existing = rule(1L, null, "1.1.1.1", null, null, LocalDateTime.now().plusHours(2), 1);
        when(mapper.selectById(1L)).thenReturn(existing);
        assertNotNull(svc.update(1L, in, "alice"));
        verify(mapper).updateById(any(AlertSuppression.class));
        assertNull(svc.update(404L, in, "alice"));

        when(mapper.selectById(2L)).thenReturn(null);
        assertFalse(svc.toggle(2L, true));
        when(mapper.selectById(1L)).thenReturn(existing);
        assertTrue(svc.toggle(1L, false));
        verify(mapper).updateById(argThat((AlertSuppression s) -> Long.valueOf(1L).equals(s.getId())
                && Integer.valueOf(0).equals(s.getEnabled())));
        assertTrue(svc.delete(1L));
        verify(mapper).deleteById(1L);
        assertFalse(svc.delete(404L));
    }
}
