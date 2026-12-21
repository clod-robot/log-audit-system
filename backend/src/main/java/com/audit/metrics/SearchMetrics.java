package com.audit.metrics;

import org.springframework.stereotype.Component;

import java.util.concurrent.atomic.LongAdder;

/**
 * 检索链路运行指标（无锁、零分配计数器）。
 *
 * <p>记录每次 ES 检索的耗时分布（固定桶直方图，Prometheus 抓取时换算为累计 {@code le} 桶）、
 * 错误数与慢查询数，供 {@link PrometheusMetricsController} 渲染。</p>
 */
@Component
public class SearchMetrics {

    /** 耗时桶上界（毫秒），最后一个桶之后归入 +Inf */
    static final long[] BUCKETS_MS = {50, 100, 200, 500, 1000, 2000, 5000};

    private final LongAdder[] buckets = new LongAdder[BUCKETS_MS.length + 1];
    private final LongAdder count = new LongAdder();
    private final LongAdder sumMs = new LongAdder();
    private final LongAdder errors = new LongAdder();
    private final LongAdder slow = new LongAdder();

    public SearchMetrics() {
        for (int i = 0; i < buckets.length; i++) {
            buckets[i] = new LongAdder();
        }
    }

    /**
     * 记录一次检索请求。
     *
     * @param ms         耗时（毫秒）
     * @param error      是否失败（含超时/异常）
     * @param slowQuery  是否超过慢查询阈值（仅成功请求计 slow）
     */
    public void record(long ms, boolean error, boolean slowQuery) {
        long v = Math.max(0L, ms);
        count.increment();
        sumMs.add(v);
        if (error) {
            errors.increment();
        } else if (slowQuery) {
            slow.increment();
        }
        int i = 0;
        while (i < BUCKETS_MS.length && v > BUCKETS_MS[i]) {
            i++;
        }
        buckets[i].increment();
    }

    public long count() {
        return count.sum();
    }

    public long sumMs() {
        return sumMs.sum();
    }

    public long errors() {
        return errors.sum();
    }

    public long slow() {
        return slow.sum();
    }

    public long[] bucketBoundsMs() {
        return BUCKETS_MS.clone();
    }

    /** 各桶原始计数（非累计）：下标 0..n-1 对应 BUCKETS_MS，下标 n 为 +Inf 溢出桶 */
    public long[] bucketCounts() {
        long[] out = new long[buckets.length];
        for (int i = 0; i < buckets.length; i++) {
            out[i] = buckets[i].sum();
        }
        return out;
    }
}
