package com.audit.metrics;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/** R1 检索指标直方图与计数器测试 */
class SearchMetricsTest {

    @Test
    void recordsHistogramBucketsAndTotals() {
        SearchMetrics m = new SearchMetrics();
        m.record(10, false, false);     // <=50 → bucket 0
        m.record(50, false, false);     // <=50 → bucket 0（边界含等号）
        m.record(51, false, false);     // <=100 → bucket 1
        m.record(999999, false, false); // 溢出桶（最后一位）
        m.record(-5, false, false);     // 负数按 0 处理 → bucket 0

        assertEquals(5, m.count());
        assertEquals(10 + 50 + 51 + 999999, m.sumMs());
        assertEquals(0, m.errors());
        assertEquals(0, m.slow());

        long[] c = m.bucketCounts();
        long[] bounds = m.bucketBoundsMs();
        assertArrayEquals(new long[]{50, 100, 200, 500, 1000, 2000, 5000}, bounds);
        assertEquals(3, c[0]);              // 10, 50, -5→0
        assertEquals(1, c[1]);              // 51
        assertEquals(0, c[2]);
        assertEquals(1, c[bounds.length]);  // 溢出桶
    }

    @Test
    void errorsAndSlowCountersAreSeparated() {
        SearchMetrics m = new SearchMetrics();
        m.record(2000, false, true);   // 成功且慢
        m.record(3000, true, true);    // 失败：只计 errors，不计 slow
        m.record(30, false, false);    // 快且成功

        assertEquals(3, m.count());
        assertEquals(1, m.errors());
        assertEquals(1, m.slow());
    }

    @Test
    void emptyMetricsAreAllZero() {
        SearchMetrics m = new SearchMetrics();
        assertEquals(0, m.count());
        assertEquals(0, m.sumMs());
        for (long v : m.bucketCounts()) {
            assertEquals(0, v);
        }
    }
}
