package com.audit.search;

import com.audit.common.PageResult;
import com.audit.entity.AuditLog;
import com.audit.mapper.AuditLogMapper;
import com.audit.query.AuditLogQuery;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 版本A检索引擎：纯 MySQL。
 *
 * <p>无 Elasticsearch / Logstash / ClickHouse / MinIO 依赖，组件精简为 MySQL + Kafka + Redis。
 * keyword 走现有 mapper 的多字段 LIKE 模糊匹配（{@code AuditLogMapper.xml} 的 LogSearchWhere），
 * 结构化条件、数据范围过滤、分页排序全部复用已验证的 SQL，零回归风险。</p>
 *
 * <p>适用于：日志量中等、以精确条件检索为主、希望最大化降低基础设施成本的部署。</p>
 */
@Component
@ConditionalOnProperty(name = "audit.search.engine", havingValue = "mysql", matchIfMissing = true)
@RequiredArgsConstructor
public class MySqlSearchEngine implements LogSearchEngine {

    private final AuditLogMapper auditLogMapper;

    @Override
    public String engineName() {
        return "mysql";
    }

    @Override
    public PageResult<AuditLog> search(AuditLogQuery q, long page, long size) {
        long total = auditLogMapper.countSearch(q);
        List<AuditLog> records = total == 0 ? List.of() : auditLogMapper.search(q);
        return PageResult.of(records, total, page, size);
    }

    @Override
    public Map<String, Object> aggregate(AuditLogQuery q, String field, int size) {
        String f = LogAggregateSupport.normalizeField(field);
        int n = LogAggregateSupport.normalizeSize(size);
        List<Map<String, Object>> rows = auditLogMapper.aggregateByField(q, f, n);
        List<Map<String, Object>> buckets = new ArrayList<>();
        if (rows != null) {
            for (Map<String, Object> row : rows) {
                if (row == null) {
                    continue;
                }
                Object val = row.get("val");
                Object cnt = row.get("cnt");
                Map<String, Object> b = new LinkedHashMap<>();
                b.put("value", val);
                b.put("count", cnt instanceof Number num ? num.longValue() : 0L);
                buckets.add(b);
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("field", f);
        out.put("buckets", buckets);
        return out;
    }
}
