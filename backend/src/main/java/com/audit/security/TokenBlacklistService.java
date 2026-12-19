package com.audit.security;

import io.jsonwebtoken.Claims;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * JWT 服务端注销（黑名单）。
 * <p>
 * 令牌签发时携带 jti；退出登录后把 jti（老令牌无 jti 时用令牌 SHA-256）写入 Redis，
 * 有效期与令牌剩余有效期一致。认证过滤器每次请求校验黑名单，实现“退出即失效”。
 * <p>
 * Redis 不可用时降级为单机内存黑名单（有熔断，避免请求线程被连接超时拖住）。
 * 多实例部署时，Redis 不可用期间仅在签发节点生效，需在运维层保证 Redis 高可用。
 * <p>
 * 性能设计：未注销结果在本地缓存 {@code audit.security.revoke-cache-ms}（默认 2 秒），
 * 把每请求一次 Redis 探测降为每 2 秒一次；本节点注销立即写正缓存并清除负缓存（即时生效），
 * 跨节点注销最迟 2 秒生效。Redis 探测前仍先查本机正缓存，注销在签发节点无任何延迟。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class TokenBlacklistService {

    private static final String KEY_PREFIX = "audit:jwt:revoked:";
    /** 用户级吊销键：值为「吊销时刻(ms)」，该用户此前签发的所有令牌全部失效 */
    private static final String USER_REVOKE_PREFIX = "audit:jwt:user-revoked:";
    /** 用户级吊销记录 TTL：必须覆盖 JWT 最长有效期（默认 24h），留一倍余量 */
    private static final long USER_REVOKE_TTL_HOURS = 48L;
    /** 本地黑名单上限，防异常令牌撑爆内存 */
    private static final int MAX_LOCAL_ENTRIES = 50_000;
    /** 令牌无过期时间时的兜底 TTL */
    private static final long DEFAULT_TTL_MS = 24 * 3600_000L;
    /** 本地过期条目清理间隔 */
    private static final long SWEEP_INTERVAL_MS = 60_000L;

    private final StringRedisTemplate redis;
    private final RedisCircuitBreaker breaker;

    /** 未注销结果的本地缓存时长（毫秒）：把每请求一次 Redis 探测降为每窗口一次；0 表示不缓存 */
    @Value("${audit.security.revoke-cache-ms:2000}")
    private long revokeCacheMs;

    private final Map<String, Long> local = new ConcurrentHashMap<>();
    /** 负缓存：key -> 未注销结果有效期（到期需回源 Redis 复核） */
    private final Map<String, Long> notRevoked = new ConcurrentHashMap<>();
    private volatile long lastSweep = System.currentTimeMillis();

    /** 计算黑名单键：优先 jti，兼容无 jti 的历史令牌（SHA-256） */
    public String keyOf(String token, Claims claims) {
        String jti = claims == null ? null : claims.getId();
        return (jti != null && !jti.isBlank()) ? jti : sha256(token);
    }

    /** 注销令牌，TTL 不超过令牌剩余有效期 */
    public void revoke(String token, Claims claims) {
        if (token == null || token.isBlank()) {
            return;
        }
        long now = System.currentTimeMillis();
        long exp = claims != null && claims.getExpiration() != null
                ? claims.getExpiration().getTime()
                : now + DEFAULT_TTL_MS;
        long ttl = Math.max(1L, Math.min(exp - now, DEFAULT_TTL_MS));
        String key = keyOf(token, claims);
        // 注销必须立即覆盖负缓存，否则本节点同一令牌会出现“刚注销仍可用”的窗口
        notRevoked.remove(key);

        sweepIfNeeded();
        if (local.size() < MAX_LOCAL_ENTRIES) {
            local.put(key, now + ttl);
        } else {
            log.warn("本地 JWT 黑名单已达上限({})，跳过本地写入，仅依赖 Redis", MAX_LOCAL_ENTRIES);
        }

        if (!breaker.allow()) {
            return;
        }
        try {
            redis.opsForValue().set(KEY_PREFIX + key, "1", Duration.ofMillis(ttl));
            breaker.onSuccess();
        } catch (RuntimeException e) {
            breaker.onFailure();
            log.warn("Redis 不可用，JWT 注销仅在本机内存生效: {}", e.getMessage());
        }
    }

    /** 是否已被注销 */
    public boolean isRevoked(String token, Claims claims) {
        String key = keyOf(token, claims);
        long now = System.currentTimeMillis();

        Long localUntil = local.get(key);
        if (localUntil != null) {
            if (localUntil > now) {
                return true;
            }
            local.remove(key);
        }
        // 负缓存命中：窗口内直接放行，不再探测 Redis（本节点注销会即时清除该缓存）
        Long notRevokedUntil = notRevoked.get(key);
        if (notRevokedUntil != null) {
            if (notRevokedUntil > now) {
                return false;
            }
            notRevoked.remove(key);
        }

        if (!breaker.allow()) {
            return false;
        }
        try {
            boolean revoked = Boolean.TRUE.equals(redis.hasKey(KEY_PREFIX + key));
            breaker.onSuccess();
            if (!revoked) {
                cacheNotRevoked(key, now);
            }
            return revoked;
        } catch (RuntimeException e) {
            breaker.onFailure();
            log.warn("Redis 不可用，JWT 黑名单降级为本地校验: {}", e.getMessage());
            return false;
        }
    }

    /** 写入“未注销”负缓存；容量超限时先清理过期项，避免异常令牌撑爆内存 */
    private void cacheNotRevoked(String key, long now) {
        if (revokeCacheMs <= 0) {
            return;
        }
        if (notRevoked.size() > MAX_LOCAL_ENTRIES) {
            notRevoked.entrySet().removeIf(e -> e.getValue() <= now);
        }
        notRevoked.put(key, now + revokeCacheMs);
    }

    private void sweepIfNeeded() {
        long now = System.currentTimeMillis();
        if (now - lastSweep < SWEEP_INTERVAL_MS) {
            return;
        }
        lastSweep = now;
        local.entrySet().removeIf(e -> e.getValue() <= now);
    }

    /** 本地缓存：username -> 吊销时刻（含缓存有效期），避免每请求回源 Redis */
    private final Map<String, CachedUserRevoke> userRevoked = new ConcurrentHashMap<>();

    /**
     * 吊销某用户此前签发的全部令牌（改密、管理员重置密码、停用账号时调用）。
     * 与单令牌黑名单不同，这里按「签发时间 &lt; 吊销时刻」判定，无需枚举历史 jti。
     * 本节点立即生效（同步更新本地缓存并写 Redis 供其余节点/蓝绿实例共享）。
     */
    public void revokeAllSessions(String username, String reason) {
        if (username == null || username.isBlank()) {
            return;
        }
        long now = System.currentTimeMillis();
        userRevoked.put(username, new CachedUserRevoke(now, now + Math.max(revokeCacheMs, 1000L)));
        if (!breaker.allow()) {
            log.warn("Redis 不可用，用户 {} 的全部会话吊销仅在本机生效（{}）", username, reason);
            return;
        }
        try {
            redis.opsForValue().set(USER_REVOKE_PREFIX + username, String.valueOf(now),
                    Duration.ofHours(USER_REVOKE_TTL_HOURS));
            breaker.onSuccess();
        } catch (RuntimeException e) {
            breaker.onFailure();
            log.warn("Redis 不可用，用户 {} 的全部会话吊销仅在本机生效（{}）: {}", username, reason, e.getMessage());
        }
    }

    /** 令牌签发时间是否早于该用户最近一次会话吊销时刻 */
    public boolean isSessionRevoked(String username, long issuedAtMs) {
        if (username == null || username.isBlank() || issuedAtMs <= 0) {
            return false;
        }
        long revokedBefore = revokedBeforeOf(username);
        return revokedBefore > 0 && issuedAtMs < revokedBefore;
    }

    private long revokedBeforeOf(String username) {
        long now = System.currentTimeMillis();
        CachedUserRevoke cached = userRevoked.get(username);
        if (cached != null) {
            if (cached.cacheUntil > now) {
                return cached.revokedBefore;
            }
            userRevoked.remove(username, cached);
        }
        if (!breaker.allow()) {
            return 0L;
        }
        try {
            String value = redis.opsForValue().get(USER_REVOKE_PREFIX + username);
            breaker.onSuccess();
            long revokedBefore = 0L;
            if (value != null && !value.isBlank()) {
                try {
                    revokedBefore = Long.parseLong(value.trim());
                } catch (NumberFormatException ignored) {
                    revokedBefore = 0L;
                }
            }
            if (userRevoked.size() > MAX_LOCAL_ENTRIES) {
                userRevoked.entrySet().removeIf(e -> e.getValue().cacheUntil <= now);
            }
            userRevoked.put(username, new CachedUserRevoke(revokedBefore, now + Math.max(revokeCacheMs, 1000L)));
            return revokedBefore;
        } catch (RuntimeException e) {
            breaker.onFailure();
            return 0L;
        }
    }

    private static final class CachedUserRevoke {
        private final long revokedBefore;
        private final long cacheUntil;

        private CachedUserRevoke(long revokedBefore, long cacheUntil) {
            this.revokedBefore = revokedBefore;
            this.cacheUntil = cacheUntil;
        }
    }

    private static String sha256(String value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            // JDK 必须支持 SHA-256，不会发生
            throw new IllegalStateException(e);
        }
    }
}
