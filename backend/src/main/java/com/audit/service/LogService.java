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

    /** 根据ID查询详情 */
    AuditLog getById(Long id);
}
