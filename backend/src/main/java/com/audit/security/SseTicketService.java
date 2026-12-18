package com.audit.security;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * SSE 一次性短期票据。
 * <p>
 * EventSource 无法设置 Authorization 头。为避免把 JWT 暴露在 URL / 反向代理访问日志中，
 * 前端先用 Bearer Token 调用 POST /sse/ticket 换取 60 秒、单次消费的随机票据，
 * 再用 ?ticket= 建立 SSE 连接。
 * <p>
 * Redis 通过 getAndDelete 保证票据只被消费一次；Redis 不可用时降级为本地内存单次消费。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SseTicketService {

    public static final long TTL_SECONDS = 60L;

    private static final String KEY_PREFIX = "audit:sse:ticket:";
    private static final int TICKET_BYTES = 32;
    private static final int MAX_LOCAL_ENTRIES = 10_000;
    private static final int MAX_TICKET_LENGTH = 128;

    private final StringRedisTemplate redis;
    private final RedisCircuitBreaker breaker;

    private final SecureRandom random = new SecureRandom();
    private final Map<String, LocalTicket> local = new ConcurrentHashMap<>();

    /** 签发一次性票据 */
    public String issue(String username) {
        byte[] buf = new byte[TICKET_BYTES];
        random.nextBytes(buf);
        String ticket = Base64.getUrlEncoder().withoutPadding().encodeToString(buf);
        long expireAt = System.currentTimeMillis() + TTL_SECONDS * 1000;

        sweepIfNeeded();
        if (local.size() < MAX_LOCAL_ENTRIES) {
            local.put(ticket, new LocalTicket(username, expireAt));
        }

        if (!breaker.allow()) {
            return ticket;
        }
        try {
            redis.opsForValue().set(KEY_PREFIX + ticket,
                    username == null ? "" : username, Duration.ofSeconds(TTL_SECONDS));
            breaker.onSuccess();
        } catch (RuntimeException e) {
            breaker.onFailure();
            log.warn("Redis 不可用，SSE 票据降级为单机内存校验: {}", e.getMessage());
        }
        return ticket;
    }

    /**
     * 单次消费票据。
     *
     * @return 有效则返回签发时的用户名，无效/已消费/过期返回 null
     */
    public String consume(String ticket) {
        if (ticket == null || ticket.isBlank() || ticket.length() > MAX_TICKET_LENGTH) {
            return null;
        }
        long now = System.currentTimeMillis();
        LocalTicket localTicket = local.remove(ticket);
        boolean localValid = localTicket != null && localTicket.expireAt > now;

        if (!breaker.allow()) {
            return localValid ? localTicket.username : null;
        }
        try {
            // Redis 可用时以 Redis 为准：票据一旦被任意节点消费，其他节点也不得再接受（多实例单次消费）
            String username = redis.opsForValue().getAndDelete(KEY_PREFIX + ticket);
            breaker.onSuccess();
            return username;
        } catch (RuntimeException e) {
            breaker.onFailure();
            log.warn("Redis 不可用，SSE 票据降级为本地校验: {}", e.getMessage());
            return localValid ? localTicket.username : null;
        }
    }

    private void sweepIfNeeded() {
        long now = System.currentTimeMillis();
        if (local.size() < MAX_LOCAL_ENTRIES / 2) {
            return;
        }
        local.entrySet().removeIf(e -> e.getValue().expireAt <= now);
    }

    private record LocalTicket(String username, long expireAt) {
    }
}
