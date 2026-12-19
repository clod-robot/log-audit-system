package com.audit.security;

import com.audit.common.BusinessException;
import com.audit.entity.SysUser;
import com.audit.mapper.SysUserMapper;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * MFA 双因素认证业务服务（等保三级「身份鉴别」密码技术因子）。
 *
 * <p>职责：绑定验证器、启用/解绑、登录二次校验、一次性恢复码核销、防暴破。
 * 密钥与恢复码摘要持久化在 sys_user；动态码已用时间步与失败计数放 Redis
 * （跨实例共享，蓝绿切换不丢，与登录锁定同一套哲学）。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class MfaService {

    private final TotpService totpService;
    private final SysUserMapper userMapper;
    private final ObjectMapper objectMapper;
    private final StringRedisTemplate redis;

    /** 已用动态码时间步（防 30 秒内重放）；生产建议 Redis，内存快路径 + Redis 共享 */
    private static final ConcurrentHashMap<String, Set<Long>> USED_STEPS = new ConcurrentHashMap<>();
    private static final String USED_KEY_PREFIX = "audit:mfa:used:";
    private static final Duration USED_TTL = Duration.ofMinutes(5);
    /** MFA 校验失败计数前缀（防爆破：5 次锁 15 分钟） */
    private static final String FAIL_KEY_PREFIX = "audit:mfa:fail:";
    private static final int MAX_MFA_FAIL = 5;
    private static final Duration MFA_FAIL_TTL = Duration.ofMinutes(16);
    /** 与 15 分钟锁定窗口一致的本地兜底计数（Redis 不可用/超时时仍能阻断爆破） */
    private static final long MFA_LOCK_MS = Duration.ofMinutes(15).toMillis();
    private static final ConcurrentHashMap<String, FailState> FAIL_FALLBACK = new ConcurrentHashMap<>();

    /**
     * 第一步绑定：生成密钥与恢复码，落库但暂不启用（mfa_enabled=0）。
     * 返回 provisioning URI（扫码）与恢复码明文——恢复码明文仅此一次展示。
     */
    public Map<String, Object> setup(String username, String issuer) {
        SysUser user = userMapper.selectByUsername(username);
        if (user == null) throw new BusinessException(400, "用户不存在");
        // 已启用 MFA 时禁止直接 setup：否则劫持会话者可静默重置密钥并关闭双因素。
        // 必须先走 disable（需动态码/恢复码二次确认）解除，才能重新绑定。
        if (user.getMfaEnabled() != null && user.getMfaEnabled() == 1) {
            throw new BusinessException(400, "MFA 已启用，如需重新绑定请先解绑（需动态码或恢复码确认）");
        }

        String secret = totpService.generateSecret();
        Set<String> recoveryCodes = totpService.generateRecoveryCodes();
        String hashesJson = toHashJson(recoveryCodes);

        userMapper.updateMfa(user.getId(), 0, secret, hashesJson);
        String uri = totpService.provisioningUri(issuer, username, secret);

        Map<String, Object> data = new LinkedHashMap<>();
        data.put("secret", secret);
        data.put("provisioningUri", uri);
        data.put("recoveryCodes", new ArrayList<>(recoveryCodes));
        log.info("MFA 绑定初始化: user={}（待验证启用）", username);
        return data;
    }

    /** 第二步启用：校验验证器给出的动态码正确后，才真正打开 MFA */
    public void enable(String username, String code) {
        SysUser user = userMapper.selectMfaByUsername(username);
        if (user == null || user.getMfaSecret() == null || user.getMfaSecret().isBlank()) {
            throw new BusinessException(400, "请先初始化 MFA 绑定");
        }
        Long step = totpService.verify(user.getMfaSecret(), code, System.currentTimeMillis());
        if (step == null) throw new BusinessException(400, "动态码错误，请重试");
        userMapper.updateMfa(user.getId(), 1, user.getMfaSecret(), user.getMfaRecoveryHash());
        USED_STEPS.computeIfAbsent(username, k -> ConcurrentHashMap.newKeySet()).add(step);
        log.info("MFA 已启用: user={}", username);
    }

    /** 解绑：需动态码或恢复码二次确认，防止误操作/会话劫持后被随意关闭 */
    public void disable(String username, String code) {
        SysUser user = userMapper.selectMfaByUsername(username);
        if (user == null || user.getMfaSecret() == null || user.getMfaSecret().isBlank()) {
            return;
        }
        boolean ok = totpService.verify(user.getMfaSecret(), code, System.currentTimeMillis()) != null;
        if (!ok) ok = consumeRecoveryCode(user, code);
        if (!ok) throw new BusinessException(400, "动态码或恢复码错误");
        userMapper.updateMfa(user.getId(), 0, null, null);
        USED_STEPS.remove(username);
        clearMfaFail(username);
        log.info("MFA 已解绑: user={}", username);
    }

    /** 查询当前用户 MFA 状态（不下发密钥/摘要） */
    public Map<String, Object> status(String username) {
        SysUser user = userMapper.selectMfaByUsername(username);
        boolean enabled = user != null && user.getMfaEnabled() != null && user.getMfaEnabled() == 1;
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("enabled", enabled);
        data.put("recoveryRemaining", enabled ? countRecovery(user.getMfaRecoveryHash()) : 0);
        return data;
    }

    /**
     * 登录二次校验：校验动态码或一次性恢复码。
     *
     * @return 校验通过返回 null；失败抛 BusinessException（含剩余次数提示）
     */
    public void verifyForLogin(String username, String code) {
        if (isMfaLocked(username)) {
            throw new BusinessException(400, "动态码错误次数过多，请 15 分钟后再试");
        }
        SysUser user = userMapper.selectMfaByUsername(username);
        if (user == null || user.getMfaEnabled() == null || user.getMfaEnabled() != 1
                || user.getMfaSecret() == null) {
            recordMfaFail(username);
            throw new BusinessException(400, "MFA 状态异常，请联系管理员");
        }

        Set<Long> used = USED_STEPS.computeIfAbsent(username, k -> loadUsed(username));
        boolean ok;        // 恢复码：形如 XXXX-XXXX-XXXX，不匹配 6 位数字才走恢复码路径
        if (!code.matches("\\d{" + TotpService.CODE_DIGITS + "}")) {
            ok = consumeRecoveryCode(user, code);
        } else {
            ok = totpService.consume(user.getMfaSecret(), code, System.currentTimeMillis(), used);
            if (ok) saveUsed(username, used);
        }

        if (!ok) {
            int left = recordMfaFail(username);
            throw new BusinessException(400, "动态码或恢复码错误，剩余 " + Math.max(0, left) + " 次");
        }
        clearMfaFail(username);
        log.info("MFA 二次校验通过: user={}", username);
    }

    // ---------------------------------------------------------- 内部方法

    /** 核销恢复码：SHA-256 摘要命中后由 SQL 原子移除（防并发重放） */
    private boolean consumeRecoveryCode(SysUser user, String code) {
        if (user.getMfaRecoveryHash() == null || user.getMfaRecoveryHash().isBlank()) return false;
        String hash = totpService.hashRecoveryCode(code);
        int rows = userMapper.updateRecoveryHash(user.getId(), hash);
        return rows > 0;
    }

    private String toHashJson(Set<String> codes) {
        List<String> hashes = new ArrayList<>();
        for (String c : codes) hashes.add(totpService.hashRecoveryCode(c));
        try {
            return objectMapper.writeValueAsString(hashes);
        } catch (Exception e) {
            throw new IllegalStateException("恢复码摘要序列化失败", e);
        }
    }

    private int countRecovery(String json) {
        if (json == null || json.isBlank()) return 0;
        try {
            List<String> list = objectMapper.readValue(json, new TypeReference<List<String>>() {});
            return list == null ? 0 : list.size();
        } catch (Exception e) {
            return 0;
        }
    }

    private int recordMfaFail(String username) {
        String key = FAIL_KEY_PREFIX + username;
        try {
            Long n = redis.opsForValue().increment(key);
            if (n != null && n == 1L) redis.expire(key, MFA_FAIL_TTL);
            // Redis 正常时以共享计数为准，清理可能残留的本地降级计数
            FAIL_FALLBACK.remove(username);
            return MAX_MFA_FAIL - (n == null ? MAX_MFA_FAIL : n.intValue());
        } catch (Exception e) {
            // 修复 fail-open：Redis 故障时改用本地计数继续锁定，而不是无限放行尝试
            int n = FAIL_FALLBACK.computeIfAbsent(username, k -> new FailState())
                    .increment(System.currentTimeMillis(), MFA_LOCK_MS);
            log.warn("MFA 失败计数写入 Redis 失败，降级为本地计数（已失败 {} 次）: {}", n, e.getMessage());
            return MAX_MFA_FAIL - n;
        }
    }

    private boolean isMfaLocked(String username) {
        long now = System.currentTimeMillis();
        FailState local = FAIL_FALLBACK.get(username);
        if (local != null) {
            if (local.locked(now)) return true;
            if (local.expired(now)) FAIL_FALLBACK.remove(username, local);
        }
        try {
            String v = redis.opsForValue().get(FAIL_KEY_PREFIX + username);
            return v != null && Integer.parseInt(v) >= MAX_MFA_FAIL;
        } catch (Exception e) {
            // Redis 不可用时仍以本地计数判定，返回 false 仅代表“Redis 侧无锁定信息”
            log.debug("读取 MFA 失败计数失败: {}", e.getMessage());
            return false;
        }
    }

    /** 校验成功后清理失败计数；Redis 异常不得让已成功的动态码变成 500 并造成重放失败 */
    private void clearMfaFail(String username) {
        FAIL_FALLBACK.remove(username);
        try {
            redis.delete(FAIL_KEY_PREFIX + username);
        } catch (Exception e) {
            log.debug("清除 MFA 失败计数失败（本地计数已清除）: {}", e.getMessage());
        }
    }

    private static final class FailState {
        private int count;
        private long expireAt;

        synchronized int increment(long now, long windowMs) {
            if (expireAt <= now) {
                count = 0;
                expireAt = now + windowMs;
            }
            if (count < Integer.MAX_VALUE) count++;
            return count;
        }

        synchronized boolean locked(long now) {
            return expireAt > now && count >= MAX_MFA_FAIL;
        }

        synchronized boolean expired(long now) {
            return expireAt <= now;
        }
    }

    private Set<Long> loadUsed(String username) {
        Set<Long> out = ConcurrentHashMap.newKeySet();
        try {
            String v = redis.opsForValue().get(USED_KEY_PREFIX + username);
            if (v != null && !v.isBlank()) {
                // 必须按 List<Long> 反序列化：List.class 会把小数字读成 Integer，
                // 与 Long 时间步比较恒不相等，导致重放保护失效
                List<Long> nums = objectMapper.readValue(v, new TypeReference<List<Long>>() {});
                if (nums != null) out.addAll(nums);
            }
        } catch (Exception e) {
            log.debug("加载已用动态码步失败: {}", e.getMessage());
        }
        return out;
    }

    private void saveUsed(String username, Set<Long> used) {
        try {
            redis.opsForValue().set(USED_KEY_PREFIX + username,
                    objectMapper.writeValueAsString(used), USED_TTL);
        } catch (Exception e) {
            log.debug("保存已用动态码步失败: {}", e.getMessage());
        }
    }
}
