package com.audit.search;

import org.junit.jupiter.api.Test;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * R1 周索引裁剪纯函数测试：只验证“选哪些索引”，并要求任何不确定场景都回退整别名（返回空列表），
 * 宁可不裁也不能漏查。
 */
class EsSearchPlannerTest {

    private static final String ALIAS = "audit-log-fulltext";

    private static String idx(EsAnalyzer a, String week, String hm) {
        return ALIAS + "-" + a.code() + "-" + week + "-" + hm;
    }

    private static final List<String> THREE_WEEKS = List.of(
            idx(EsAnalyzer.NGRAM, "2026w50", "010000"),
            idx(EsAnalyzer.NGRAM, "2026w51", "010000"),
            idx(EsAnalyzer.NGRAM, "2026w52", "010000"));
    private static final LocalDate TODAY = LocalDate.of(2026, 12, 21); // 2026w52

    @Test
    void noTimeRangeFallsBackToAlias() {
        assertTrue(EsSearchPlanner.plan(THREE_WEEKS, null, null, TODAY).isEmpty());
    }

    @Test
    void singleDayQueryKeepsOnlyThatWeekIndex() {
        LocalDateTime start = LocalDateTime.of(2026, 12, 21, 0, 0, 0);
        LocalDateTime end = LocalDateTime.of(2026, 12, 21, 23, 59, 59);
        List<String> planned = EsSearchPlanner.plan(THREE_WEEKS, start, end, TODAY);
        assertEquals(List.of(idx(EsAnalyzer.NGRAM, "2026w52", "010000")), planned);
    }

    @Test
    void crossWeekRangeKeepsBothWeeks() {
        // 2026-12-14(周一, W51) ~ 2026-12-22(周二, W52)
        LocalDateTime start = LocalDateTime.of(2026, 12, 14, 0, 0, 0);
        LocalDateTime end = LocalDateTime.of(2026, 12, 22, 10, 0, 0);
        List<String> planned = EsSearchPlanner.plan(THREE_WEEKS, start, end, TODAY);
        assertEquals(List.of(
                idx(EsAnalyzer.NGRAM, "2026w51", "010000"),
                idx(EsAnalyzer.NGRAM, "2026w52", "010000")), planned);
    }

    @Test
    void legacyAndUnrecognizedIndicesAreAlwaysKept() {
        // 旧版同名索引与历史时间戳命名索引无法判断周归属：保留，宁多查不漏查
        List<String> all = List.of(
                ALIAS,
                ALIAS + "-ngram-20261221093000123",
                idx(EsAnalyzer.NGRAM, "2026w51", "010000"),
                idx(EsAnalyzer.NGRAM, "2026w52", "020000"));
        LocalDateTime start = LocalDateTime.of(2026, 12, 21, 0, 0, 0);
        LocalDateTime end = LocalDateTime.of(2026, 12, 21, 12, 0, 0);
        List<String> planned = EsSearchPlanner.plan(all, start, end, TODAY);
        assertTrue(planned.contains(ALIAS));
        assertTrue(planned.contains(ALIAS + "-ngram-20261221093000123"));
        assertTrue(planned.contains(idx(EsAnalyzer.NGRAM, "2026w52", "020000")));
        assertFalse(planned.contains(idx(EsAnalyzer.NGRAM, "2026w51", "010000")));
    }

    @Test
    void rangeOverMaxPruneDaysSkipsPruning() {
        LocalDateTime start = LocalDateTime.of(2026, 1, 1, 0, 0, 0);
        LocalDateTime end = LocalDateTime.of(2026, 12, 21, 0, 0, 0); // >120 天
        assertTrue(EsSearchPlanner.plan(THREE_WEEKS, start, end, TODAY).isEmpty());
    }

    @Test
    void nothingPrunedOrNothingLeftFallsBackToAlias() {
        // 全部索引都在查询周内 → 没裁掉任何索引 → 回退整别名
        LocalDateTime start = LocalDateTime.of(2026, 12, 21, 0, 0, 0);
        LocalDateTime end = LocalDateTime.of(2026, 12, 21, 12, 0, 0);
        List<String> onlyWeek52 = List.of(
                idx(EsAnalyzer.NGRAM, "2026w52", "010000"),
                idx(EsAnalyzer.IK_SMART, "2026w52", "020000"));
        assertTrue(EsSearchPlanner.plan(onlyWeek52, start, end, TODAY).isEmpty());
        // 查询周没有任何索引 → 回退整别名（交给 ES 返回空，不因时钟/计算异常漏查）
        LocalDateTime old = LocalDateTime.of(2026, 6, 1, 0, 0, 0);
        assertTrue(EsSearchPlanner.plan(THREE_WEEKS, old, old.plusDays(1), TODAY).isEmpty());
        // 空索引列表
        assertTrue(EsSearchPlanner.plan(List.of(), start, end, TODAY).isEmpty());
    }

    @Test
    void isoWeekBasedYearBoundary() {
        // 2027-01-01 是周五，ISO 周为 2026w53；2027w01 从 2027-01-04 才开始
        assertEquals("2026w53", EsSearchPlanner.weekKey(LocalDate.of(2027, 1, 1)));
        assertEquals("2027w01", EsSearchPlanner.weekKey(LocalDate.of(2027, 1, 4)));
        List<String> all = List.of(
                idx(EsAnalyzer.NGRAM, "2026w52", "010000"),
                idx(EsAnalyzer.NGRAM, "2026w53", "010000"),
                idx(EsAnalyzer.NGRAM, "2027w01", "010000"));
        LocalDateTime start = LocalDateTime.of(2026, 12, 28, 0, 0, 0);
        LocalDateTime end = LocalDateTime.of(2027, 1, 3, 23, 59, 59);
        List<String> planned = EsSearchPlanner.plan(all, start, end, LocalDate.of(2027, 1, 3));
        assertEquals(List.of(idx(EsAnalyzer.NGRAM, "2026w53", "010000")), planned);
    }

    @Test
    void endOnlyRangeKeepsWeeksUpToEndWeek() {
        // 只给 endTime（2026-12-16，W51）：保留 <= W51 的索引，W52 被裁掉
        LocalDateTime end = LocalDateTime.of(2026, 12, 16, 12, 0, 0);
        List<String> planned = EsSearchPlanner.plan(THREE_WEEKS, null, end, TODAY);
        assertEquals(List.of(
                idx(EsAnalyzer.NGRAM, "2026w50", "010000"),
                idx(EsAnalyzer.NGRAM, "2026w51", "010000")), planned);
    }
}
