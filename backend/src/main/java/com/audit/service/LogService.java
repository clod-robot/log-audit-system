package com.audit.service;

import com.audit.common.PageResult;
import com.audit.entity.AuditLog;
import java.util.Map;

public interface LogService {
    /** 保存规范化日志（Kafka 单条消费/内部调用） */
    void saveNormalizedLog(Map<String, Object> record);

    /** 批量保存规范化日志（Kafka 批量消费），减少 MySQL 单条写入开销 */
    void saveNormalizedLogBatch(java.util.List<Map<String, Object>> records);

    /** 多条件组合检索（ES 全文 + 过滤） */
    PageResult<AuditLog> search(Map<String, Object> query, long page, long size);

    /**
     * 字段 TopN 聚合统计（双引擎实现：MySQL GROUP BY / ES terms 聚合，返回结构一致）。
     * query 条件与 {@link #search} 相同并强制应用当前用户数据范围；field 限白名单，size 上限 50。
     *
     * @return {"field": "...", "buckets": [{"value": ..., "count": n}, ...]}
     */
    Map<String, Object> aggregate(Map<String, Object> query, String field, int size);

    /** 根据ID查询详情 */
    AuditLog getById(Long id);
}
