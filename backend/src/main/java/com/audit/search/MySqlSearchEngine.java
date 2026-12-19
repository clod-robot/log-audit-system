package com.audit.search;

import com.audit.common.PageResult;
import com.audit.entity.AuditLog;
import com.audit.mapper.AuditLogMapper;
import com.audit.query.AuditLogQuery;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import java.util.List;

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
}
