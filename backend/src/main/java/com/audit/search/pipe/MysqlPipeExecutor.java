package com.audit.search.pipe;

import com.audit.mapper.AuditLogMapper;
import com.audit.query.AuditLogQuery;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** 版本A管道执行器：SQL 聚合下推到 MySQL GROUP BY。 */
@Component
@ConditionalOnProperty(name = "audit.search.engine", havingValue = "mysql", matchIfMissing = true)
@RequiredArgsConstructor
public class MysqlPipeExecutor implements PipeExecutor {

    private final AuditLogMapper auditLogMapper;

    @Override
    public String engine() {
        return "mysql";
    }

    @Override
    public List<Map<String, Object>> scan(AuditLogQuery base, PipeModel.Query pipe, int limit) {
        // BUG-03：sort/top 下推为白名单列 ORDER BY，limit 已由 PipeEngine 收敛为 min(pipeMaxRows, head/top N)
        String sortField = null;
        boolean sortDesc = true;
        PipeModel.Sort effective = effectiveSort(pipe);
        if (effective != null && PipeFieldCatalog.names().contains(effective.field())) {
            sortField = effective.field();
            sortDesc = effective.desc();
        }
        List<PipeModel.Condition> filters = new PipeFilterList(pipe.allFilters(), sortField, sortDesc);
        List<Map<String, Object>> rows = auditLogMapper.pipeScan(base, filters, PipeExecutor.effectiveLimit(pipe, limit));
        List<Map<String, Object>> out = new ArrayList<>();
        if (rows != null) {
            for (Map<String, Object> row : rows) out.add(PipeRows.normalizeScan(row));
        }
        return out;
    }

    @Override
    public List<Map<String, Object>> aggregate(AuditLogQuery base, PipeModel.Query pipe, int limit) {
        PipeModel.Agg agg = pipe.agg();
        // BUG-03：stats 的 sort/top 映射到聚合列别名（count->cnt / metric->metric / field->val）
        String sortField = null;
        boolean sortDesc = true;
        PipeModel.Sort effective = effectiveSort(pipe);
        if (effective != null && isAggregateSortKey(effective.field())) {
            sortField = effective.field();
            sortDesc = effective.desc();
        }
        List<PipeModel.Condition> filters = new PipeFilterList(pipe.allFilters(), sortField, sortDesc);
        List<Map<String, Object>> rows = auditLogMapper.pipeAggregate(
                base, filters, pipe.groupBy(), agg.func(), agg.field(), PipeExecutor.effectiveLimit(pipe, limit));
        List<Map<String, Object>> out = new ArrayList<>();
        if (rows != null) {
            for (Map<String, Object> row : rows) {
                out.add(PipeRows.normalizeAggregate(row.get("val"), row.get("cnt"), row.get("metric")));
            }
        }
        return out;
    }

    /** top N by 字段 等价于按该字段降序排序后取前 N；与 top 同时存在时 top 的排序覆盖 sort */
    private static PipeModel.Sort effectiveSort(PipeModel.Query pipe) {
        if (pipe.top() != null) {
            return new PipeModel.Sort(pipe.topField(), true);
        }
        return pipe.sort();
    }

    private static boolean isAggregateSortKey(String field) {
        return "count".equals(field) || "metric".equals(field) || "field".equals(field);
    }

}
