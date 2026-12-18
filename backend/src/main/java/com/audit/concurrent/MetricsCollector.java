package com.audit.concurrent;

import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;

/**
 * 【多线程优化】无锁指标收集器
 *
 * 使用 LongAdder 替代 AtomicLong：高并发计数场景下，
 * LongAdder 通过分段 Cell 分散竞争，吞吐量提升一个数量级，避免 CPU 飙升。
 */
@Component
public class MetricsCollector {

    /** 分段计数：key -> 计数器 */
    private final ConcurrentHashMap<String, LongAdder> counters = new ConcurrentHashMap<>();

    public void increment(String key) {
        counters.computeIfAbsent(key, k -> new LongAdder()).increment();
    }

    public void add(String key, long delta) {
        counters.computeIfAbsent(key, k -> new LongAdder()).add(delta);
    }

    public long get(String key) {
        LongAdder a = counters.get(key);
        return a == null ? 0 : a.sum();
    }

    public void reset(String key) {
        LongAdder a = counters.get(key);
        if (a != null) a.reset();
    }

    /** 导出所有指标（大屏/SSE 使用） */
    public Map<String, Object> snapshot() {
        Map<String, Object> m = new LinkedHashMap<>();
        counters.forEach((k, v) -> m.put(k, v.sum()));
        return m;
    }
}
