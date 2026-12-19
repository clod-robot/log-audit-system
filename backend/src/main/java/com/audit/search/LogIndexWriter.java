package com.audit.search;

import com.audit.entity.AuditLog;

import java.util.List;

/**
 * 审计日志二级索引写入器。
 *
 * <p>在 MySQL 落库成功后调用。版本A（mysql）为空实现（no-op），零开销；
 * 版本B（elasticsearch）异步 bulk 写入 ES。这样两个版本共用同一条落库链路，
 * 只在索引写入处分叉，避免重复代码和回归风险。</p>
 */
public interface LogIndexWriter {

    /** 引擎标识 */
    String engineName();

    /** 批量索引（落库成功后调用，实现方需保证不阻塞主流程） */
    void writeBatch(List<AuditLog> logs);

    /** 单条索引 */
    default void write(AuditLog log) {
        if (log != null) {
            writeBatch(List.of(log));
        }
    }
}
