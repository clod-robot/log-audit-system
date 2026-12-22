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
        List<Map<String, Object>> rows = auditLogMapper.pipeScan(base, pipe.allFilters(), limit);
        List<Map<String, Object>> out = new ArrayList<>();
        if (rows != null) {
            for (Map<String, Object> row : rows) out.add(PipeRows.normalizeScan(row));
        }
        return out;
    }

    @Override
    public List<Map<String, Object>> aggregate(AuditLogQuery base, PipeModel.Query pipe, int limit) {
        PipeModel.Agg agg = pipe.agg();
        List<Map<String, Object>> rows = auditLogMapper.pipeAggregate(
                base, pipe.allFilters(), pipe.groupBy(), agg.func(), agg.field(), limit);
        List<Map<String, Object>> out = new ArrayList<>();
        if (rows != null) {
            for (Map<String, Object> row : rows) {
                out.add(PipeRows.normalizeAggregate(row.get("val"), row.get("cnt"), row.get("metric")));
            }
        }
        return out;
    }

}
