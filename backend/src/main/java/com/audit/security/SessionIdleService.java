package com.audit.security;

import io.jsonwebtoken.Claims;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 服务端空闲会话控制：JWT 默认 24h，但超过 30 分钟无任何请求即失效。
 * <p>
 * 每次带令牌的请求都会把最后活跃时间滑动续期；若 Redis 中不存在活跃记录，
 * 则按令牌签发时间判断——签发超过空闲阈值同样拒绝。前端 30 分钟无操作自动退出
 * 是体验层行为，这里是服务端强制层（绕过前端直接带令牌调用也会 401）。
 * <p>
 * 性能与正确性设计：
 * <ul>
 *   <li>活跃时间以本机内存为准（精确到请求），Redis 仅作为跨实例/重启后的兜底；</li>
 *   <li>Redis 写入按 {@code audit.security.idle-sync-ms}（默认 10 秒）节流，避免每请求同步 SET；</li>
 *   <li>从 Redis 读到的活跃时间是真实值的“下界”（最多滞后一个节流窗口），因此判定阈值
 *       额外加上该窗口做容差，跨实例绝不会把仍在活跃的会话误判为空闲；</li>
 *   <li>本机精确时间优先，因此空闲失效最多比其他节点晚一个节流窗口（默认 10 秒），不会提前。</li>
 * </ul>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SessionIdleService {

    private static final String KEY_PREFIX = "audit:jwt:last:";

    private final StringRedisTemplate redis;
    private final RedisCircuitBreaker breaker;

    @Value("${audit.security.idle-timeout-ms:1800000}")
    private long idleTimeoutMs;

    /** Redis 活跃时间最小写入间隔（毫秒）；0 表示每个请求都同步写（旧行为） */
    @Value("${audit.security.idle-sync-ms:10000}")
    private long idleSyncMs;

    private final Map<String, Activity> local = new ConcurrentHashMap<>();

    /** UX-03：下发给前端的空闲超时（毫秒），前端据此驱动无操作自动退出，避免硬编码漂移 */
    public long getIdleTimeoutMs() {
        return idleTimeoutMs > 0 ? idleTimeoutMs : 1_800_000L;
    }

    /** 当前请求是否因空闲超时而应拒绝 */
    public boolean isIdleExpired(String key, Claims claims) {
        long now = System.currentTimeMillis();
        Long last = null;
        boolean sharedLowerBound = false;

        Activity act = local.get(key);
        if (act != null && act.lastActive > 0) {
            last = act.lastActive;
        } else {
            Long shared = readShared(key);
            if (shared != null) {
                last = shared;
                sharedLowerBound = true;
                // 回填本地：后续请求不再回源 Redis
                Activity created = local.computeIfAbsent(key, k -> new Activity());
                if (created.lastActive < shared) {
                    created.lastActive = shared;
                }
            }
        }
        if (last == null && claims != null && claims.getIssuedAt() != null) {
            // 首次请求：以签发时间兜底（例如服务重启后 Redis 记录丢失）
            last = claims.getIssuedAt().getTime();
            sharedLowerBound = false;
        }
        // 共享记录最多滞后 idleSyncMs，判定时补上该容差，避免跨实例误杀活跃会话
        long threshold = sharedLowerBound ? idleTimeoutMs + Math.max(0L, idleSyncMs) : idleTimeoutMs;
        if (last != null && now - last > threshold) return true;
        touch(key, now);
        return false;
    }

    /** 登录/续期：写入活跃时间 */
    public void touch(String key) {
        touch(key, System.currentTimeMillis());
    }

    /** 只从 Redis 读取活跃时间（不带本地回填），失败返回 null 触发降级 */
    private Long readShared(String key) {
        if (!breaker.allow()) {
            return null;
        }
        try {
            String v = redis.opsForValue().get(KEY_PREFIX + key);
            breaker.onSuccess();
            return v == null ? null : Long.parseLong(v);
        } catch (RuntimeException e) {
            breaker.onFailure();
            log.warn("Redis 不可用，空闲会话校验降级为本地: {}", e.getMessage());
            return null;
        }
    }

    private void touch(String key, long now) {
        if (local.size() > 50_000) local.clear();
        Activity act = local.computeIfAbsent(key, k -> new Activity());
        act.lastActive = now;
        // 节流：窗口内只更新本地，不写 Redis；首次（lastSynced=0）或窗口到期才同步
        if (idleSyncMs > 0 && act.lastSynced > 0 && now - act.lastSynced < idleSyncMs) {
            return;
        }
        act.lastSynced = now;
        if (!breaker.allow()) return;
        try {
            redis.opsForValue().set(KEY_PREFIX + key, String.valueOf(now),
                    Duration.ofMillis(Math.max(1L, idleTimeoutMs)));
            breaker.onSuccess();
        } catch (RuntimeException e) {
            breaker.onFailure();
            // 写失败：清空同步时间戳，下个请求立即重试，避免 Redis 记录长时间滞后
            act.lastSynced = 0;
        }
    }

    /** 本地活跃记录：lastActive 为最后请求时间，lastSynced 为最后一次成功写 Redis 的时间 */
    private static final class Activity {
        private volatile long lastActive;
        private volatile long lastSynced;
    }
}
