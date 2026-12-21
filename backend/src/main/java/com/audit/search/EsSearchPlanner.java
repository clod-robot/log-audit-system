package com.audit.search;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.time.temporal.IsoFields;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 检索候选周索引裁剪（纯函数，无 I/O，可单测）。
 *
 * <p>P1 起 ES 按 ISO 周建物理索引（{@code {alias}-{analyzer}-{yyyy}W{ww}-{HHmmss}}），
 * 读别名覆盖全部周索引（留存 1 年约 52 个）。检索若一律打整别名，ES 要广播到所有周的所有分片
 * （52 索引 × 3 分片 = 156 个分片）；按查询的时间范围只查命中的周索引，可把常态查询收敛到个位数分片。</p>
 *
 * <p><b>正确性红线</b>：裁剪只影响“查哪些索引”，不改变查询体里的 logTime range 过滤与数据范围（DataScope）过滤。
 * 任何无法解析的索引名（旧版同名索引、历史时间戳命名索引）一律保留不裁；
 * 无时间范围 / 索引列表为空 / 范围过大 / 裁剪后为空 时返回空列表，由调用方回退整别名。</p>
 */
public final class EsSearchPlanner {

    /** 周索引名尾部：-{yyyy}W{ww}-{HHmmss} */
    private static final Pattern WEEK_KEY = Pattern.compile("-(\\d{4}W\\d{2})-\\d{6}$");

    /** 时间范围超过该天数（约 17 周）不做裁剪，直接查整别名，避免大范围下逐个拼索引反而更慢 */
    static final long MAX_PRUNE_DAYS = 120L;

    private EsSearchPlanner() {
    }

    /** 日期所属 ISO 周键，如 2026W52（与索引命名规则一致） */
    public static String weekKey(LocalDate d) {
        return String.format("%04dW%02d", d.get(IsoFields.WEEK_BASED_YEAR),
                d.get(IsoFields.WEEK_OF_WEEK_BASED_YEAR));
    }

    /** 从索引名解析周键；非周索引（旧版/异名）返回 null */
    public static String weekKeyOfIndex(String index) {
        if (index == null) {
            return null;
        }
        Matcher m = WEEK_KEY.matcher(index);
        return m.find() ? m.group(1) : null;
    }

    /**
     * 选出本次检索需要查询的周索引。
     *
     * @param allIndices 读别名下的全部物理索引（可含旧版索引）
     * @param start      查询起始时间（可空）
     * @param end        查询结束时间（可空）
     * @param today      当前日期（测试注入；空则取系统日期）
     * @return 命中周索引 + 无法识别的索引；空列表表示“不裁剪，回退整别名”
     */
    public static List<String> plan(List<String> allIndices, LocalDateTime start, LocalDateTime end, LocalDate today) {
        if (allIndices == null || allIndices.isEmpty()) {
            return List.of();
        }
        if (start == null && end == null) {
            return List.of(); // 无时间范围：整别名
        }
        LocalDate todaySafe = today == null ? LocalDate.now() : today;
        LocalDate startDate = start == null ? null : start.toLocalDate();
        LocalDate endDate = end == null ? todaySafe : end.toLocalDate();
        if (startDate != null && endDate.isBefore(startDate)) {
            return List.of(); // 非法范围：交给 ES 正常返回空
        }
        if (startDate != null && ChronoUnit.DAYS.between(startDate, endDate) > MAX_PRUNE_DAYS) {
            return List.of(); // 范围过大：裁剪收益不抵拼索引开销
        }
        String startWeek = startDate == null ? null : weekKey(startDate);
        String endWeek = weekKey(endDate);

        List<String> kept = new ArrayList<>();
        boolean prunedAny = false;
        for (String idx : allIndices) {
            String wk = weekKeyOfIndex(idx);
            if (wk == null) {
                kept.add(idx); // 旧版/异名索引无法判断周归属：保留，宁可多查不可漏查
                continue;
            }
            if ((startWeek == null || wk.compareTo(startWeek) >= 0) && wk.compareTo(endWeek) <= 0) {
                kept.add(idx);
            } else {
                prunedAny = true;
            }
        }
        if (!prunedAny || kept.isEmpty()) {
            return List.of(); // 没裁掉任何东西、或全被裁掉（防计算/时钟异常导致查空）→ 回退整别名
        }
        return kept;
    }
}
