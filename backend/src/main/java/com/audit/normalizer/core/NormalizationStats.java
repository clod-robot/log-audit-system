package com.audit.normalizer.core;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;

/**
 * 【单例 + 无锁计数】范式化运行指标
 *
 * <p>按解析器、解析状态分别累计，供管理端观察各格式命中率与未知日志占比。</p>
 */
public final class NormalizationStats {

    private static final NormalizationStats INSTANCE = new NormalizationStats();

    private final ConcurrentHashMap<String, LongAdder> byParser = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, LongAdder> byStatus = new ConcurrentHashMap<>();
    private final LongAdder total = new LongAdder();

    private NormalizationStats() {
    }

    public static NormalizationStats get() {
        return INSTANCE;
    }

    public void record(String parser, String status) {
        total.increment();
        byParser.computeIfAbsent(parser == null ? "unknown" : parser, k -> new LongAdder()).increment();
        byStatus.computeIfAbsent(status == null ? "UNKNOWN" : status, k -> new LongAdder()).increment();
    }

    public Map<String, Object> snapshot() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("total", total.sum());
        Map<String, Long> parsers = new LinkedHashMap<>();
        byParser.forEach((k, v) -> parsers.put(k, v.sum()));
        result.put("byParser", parsers);
        Map<String, Long> statuses = new LinkedHashMap<>();
        byStatus.forEach((k, v) -> statuses.put(k, v.sum()));
        result.put("byStatus", statuses);
        return result;
    }
}
