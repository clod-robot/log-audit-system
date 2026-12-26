package com.audit.search.pipe;

import com.audit.query.AuditLogQuery;
import com.audit.search.SearchProperties;
import com.audit.service.LogService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

/**
 * 类 SPL 管道编排：解析 → 条件/数据范围下推 → 双引擎执行 → 统一 sort/top/head 收尾。
 *
 * <p>安全边界：解析器禁止脚本引擎与未知指令；字段白名单；SQL/DSL 只允许固定映射；
 * 时间范围、扫描行数、返回行数都有硬上限；数据范围由 {@link LogService#toQuery} 强制注入。</p>
 */
@Service
@RequiredArgsConstructor
public class PipeEngine {

    private final SearchProperties props;
    private final LogService logService;
    private final List<PipeExecutor> executors;

    /** 保存检索/定时检索前的语法校验（不执行查询） */
    public void validate(String pipeText) {
        new PipeParser(props.getPipeMaxLength(), props.getPipeMaxStages()).parse(pipeText);
    }

    public PipeModel.Result execute(String pipeText, Map<String, Object> query) {
        long t0 = System.nanoTime();
        PipeModel.Query pipe = new PipeParser(props.getPipeMaxLength(), props.getPipeMaxStages()).parse(pipeText);
        AuditLogQuery base = logService.toQuery(query == null ? Map.of() : query, 1, 1);
        boundTimeRange(base);

        PipeExecutor executor = executors.stream()
                .filter(e -> e.engine().equalsIgnoreCase(props.getEngine()))
                .findFirst()
                .orElseThrow(() -> new IllegalStateException("未找到检索引擎对应的管道执行器: " + props.getEngine()));

        int cap = Math.max(1, props.getPipeMaxRows());
        // BUG-03：top/head 的 N 与配置上限取最小后下推到 SQL LIMIT / ES size，
        // 执行器内部同时按同一 N 做 ORDER BY / terms 排序下推。
        int fetchLimit = PipeExecutor.effectiveLimit(pipe, cap);
        boolean stats = pipe.agg() != null;
        List<Map<String, Object>> fetched = stats
                ? executor.aggregate(base, pipe, fetchLimit)
                : executor.scan(base, pipe, fetchLimit);
        boolean truncated = fetched != null && fetched.size() >= cap;
        if (fetched instanceof PipeRows.RowList rowList && rowList.truncated()) {
            truncated = true;
        }
        List<Map<String, Object>> rows = new ArrayList<>(fetched == null ? List.of() : fetched);

        if (pipe.sort() != null) {
            rows.sort(comparator(pipe.sort().field(), pipe.sort().desc()));
        }
        if (pipe.top() != null) {
            rows.sort(comparator(pipe.topField(), true));
            rows = new ArrayList<>(rows.subList(0, Math.min(rows.size(), pipe.top())));
        }
        if (pipe.head() != null) {
            rows = new ArrayList<>(rows.subList(0, Math.min(rows.size(), Math.min(pipe.head(), cap))));
        }
        return new PipeModel.Result(executor.engine(), stats ? "stats" : "rows",
                List.copyOf(rows), truncated, (System.nanoTime() - t0) / 1_000_000L);
    }

    private void boundTimeRange(AuditLogQuery base) {
        int days = Math.max(1, props.getPipeMaxRangeDays());
        if (base.startTime == null && base.endTime == null) {
            base.endTime = LocalDateTime.now();
            base.startTime = base.endTime.minusDays(days);
            return;
        }
        if (base.startTime == null) base.startTime = base.endTime.minusDays(days);
        if (base.endTime == null) base.endTime = base.startTime.plusDays(days);
        if (base.endTime.isBefore(base.startTime)) {
            throw new IllegalArgumentException("结束时间不能早于开始时间");
        }
        if (Duration.between(base.startTime, base.endTime).toDays() > days) {
            throw new IllegalArgumentException("查询时间范围不能超过 " + days + " 天，请收窄范围");
        }
    }

    private Comparator<Map<String, Object>> comparator(String field, boolean desc) {
        return (a, b) -> {
            Object va = valueOf(a, field);
            Object vb = valueOf(b, field);
            if (va == null && vb == null) return 0;
            if (va == null) return 1;   // 空值始终最后（不受升降序影响）
            if (vb == null) return -1;
            int c;
            if (va instanceof Number na && vb instanceof Number nb) {
                c = Double.compare(na.doubleValue(), nb.doubleValue());
            } else {
                c = String.valueOf(va).compareTo(String.valueOf(vb));
            }
            return desc ? -c : c;
        };
    }

    private Object valueOf(Map<String, Object> row, String field) {
        if (row.containsKey(field)) return row.get(field);
        if ("count".equals(field)) return row.get("count");
        if ("metric".equals(field)) return row.get("metric");
        if ("field".equals(field)) return row.get("field");
        return null;
    }
}
