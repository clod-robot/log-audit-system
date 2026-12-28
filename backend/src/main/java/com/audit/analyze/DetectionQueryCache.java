package com.audit.analyze;

import com.audit.concurrent.MetricsCollector;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.Supplier;

/**
 * OPT-C4 实时检测查库治理：短 TTL 本地缓存。
 *
 * <p>实时检测（行为基线 + UEBA 4 个模型）在每条日志入库后会做多次单行查询
 * （基线/状态 SELECT、当日/小时 COUNT）。高吞吐下这些查询与批量落库争用 MySQL，
 * 本缓存把同一主体的重复查询在短时间窗口内合并为一次：</p>
 * <ul>
 *   <li>{@link Kind#BASELINE}：行为基线，默认 60s（训练任务 upsert 时主动失效）；</li>
 *   <li>{@link Kind#UEBA_STATE}：UEBA 状态，默认 120s（FirstSeen 在线学习后主动失效）；</li>
 *   <li>{@link Kind#COUNT}：当日/小时计数，默认 10s（近似实时，偏差不超过 TTL）。</li>
 * </ul>
 * <p>缓存 null（未命中数据库）同样缓存，避免冷启动期间每条日志反复查空。
 * 仅做查询结果缓存，不改变任何检测规则、阈值与去重窗口；可通过
 * {@code audit.detection.cache.enabled=false} 整体回退。</p>
 */
@Slf4j
@Component
public class DetectionQueryCache {

    public enum Kind { BASELINE, UEBA_STATE, COUNT }

    private static final Object NULL = new Object();

    private static final class Entry {
        final Object value;
        final long expireAt;

        Entry(Object value, long expireAt) {
            this.value = value;
            this.expireAt = expireAt;
        }
    }

    @Value("${audit.detection.cache.enabled:true}")
    private boolean enabled = true;

    @Value("${audit.detection.cache.baseline-ttl-seconds:60}")
    private long baselineTtlSeconds = 60;

    @Value("${audit.detection.cache.state-ttl-seconds:120}")
    private long stateTtlSeconds = 120;

    @Value("${audit.detection.cache.count-ttl-seconds:10}")
    private long countTtlSeconds = 10;

    @Value("${audit.detection.cache.max-entries:20000}")
    private int maxEntries = 20000;

    @Autowired(required = false)
    private MetricsCollector metrics;

    private final ConcurrentHashMap<String, Entry> cache = new ConcurrentHashMap<>();
    private final LongAdder hits = new LongAdder();
    private final LongAdder misses = new LongAdder();
    private final LongAdder bypass = new LongAdder();

    /**
     * 读取缓存，未命中或已过期时调用 {@code loader} 回源并写入缓存。
     * {@code loader} 返回 null 时缓存空值，TTL 内不再回源。
     */
    @SuppressWarnings("unchecked")
    public <T> T get(Kind kind, String key, Supplier<T> loader) {
        if (!enabled || loader == null) {
            bypass.increment();
            if (metrics != null) metrics.increment("detect.cache.bypass");
            return loader == null ? null : loader.get();
        }
        long now = System.currentTimeMillis();
        String k = kind.name() + '|' + key;
        Entry e = cache.get(k);
        if (e != null) {
            if (e.expireAt > now) {
                hits.increment();
                if (metrics != null) metrics.increment("detect.cache.hit");
                return e.value == NULL ? null : (T) e.value;
            }
            cache.remove(k, e);
        }
        misses.increment();
        if (metrics != null) metrics.increment("detect.cache.miss");
        T v = loader.get();
        put(k, v, ttlMillis(kind), now);
        return v;
    }

    /** 数据变更后主动失效（训练 upsert / 在线学习写入后调用） */
    public void invalidate(Kind kind, String key) {
        cache.remove(kind.name() + '|' + key);
    }

    public void invalidateAll() {
        cache.clear();
    }

    public long hits() {
        return hits.sum();
    }

    public long misses() {
        return misses.sum();
    }

    public long bypassCount() {
        return bypass.sum();
    }

    public int size() {
        return cache.size();
    }

    private void put(String k, Object v, long ttlMillis, long now) {
        if (ttlMillis <= 0) return;
        if (cache.size() >= maxEntries) {
            purgeExpired(now);
            if (cache.size() >= maxEntries) {
                return; // 已达上限：跳过写入，不淘汰未过期数据，避免抖动
            }
        }
        cache.put(k, new Entry(v == null ? NULL : v, now + ttlMillis));
    }

    private void purgeExpired(long now) {
        cache.entrySet().removeIf(en -> en.getValue().expireAt <= now);
    }

    private long ttlMillis(Kind kind) {
        return switch (kind) {
            case BASELINE -> baselineTtlSeconds * 1000L;
            case UEBA_STATE -> stateTtlSeconds * 1000L;
            case COUNT -> countTtlSeconds * 1000L;
        };
    }

    // ===== 供单元测试注入的配置入口（生产由 Spring @Value 注入） =====

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public void setBaselineTtlSeconds(long baselineTtlSeconds) {
        this.baselineTtlSeconds = baselineTtlSeconds;
    }

    public void setStateTtlSeconds(long stateTtlSeconds) {
        this.stateTtlSeconds = stateTtlSeconds;
    }

    public void setCountTtlSeconds(long countTtlSeconds) {
        this.countTtlSeconds = countTtlSeconds;
    }

    public void setMaxEntries(int maxEntries) {
        this.maxEntries = maxEntries;
    }

    public void setMetrics(MetricsCollector metrics) {
        this.metrics = metrics;
    }
}
