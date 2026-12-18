package com.audit.security;

import org.springframework.stereotype.Component;

/**
 * Redis 轻量熔断器。
 * <p>
 * 注销黑名单与 SSE 票据校验都属于“Redis 可选、本地兜底”的场景。
 * 当 Redis 不可达时，如果每个请求都去重试，会按连接超时（默认 3s）拖慢请求线程，
 * 因此失败后进入冷却期，冷却期内直接走本地内存实现。
 */
@Component
public class RedisCircuitBreaker {

    /** 失败后的冷却时间 */
    private static final long COOLDOWN_MS = 30_000L;

    private volatile long openUntil;

    public boolean allow() {
        return System.currentTimeMillis() >= openUntil;
    }

    public void onFailure() {
        openUntil = System.currentTimeMillis() + COOLDOWN_MS;
    }

    public void onSuccess() {
        openUntil = 0;
    }
}
