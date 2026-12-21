package com.audit.detection;

import com.audit.entity.AuditLog;

import java.time.LocalDateTime;
import java.util.List;
import java.util.function.Consumer;

/**
 * 规则回测的只读日志源：按当前检索引擎（MySQL 键集扫描 / ES search_after）顺序扫描时间范围内的日志。
 * 两种实现语义一致：按 (logTime ASC, id ASC) 顺序、不含已删除、最多扫描 maxScan 条。
 */
public interface BacktestLogSource {

    /** 引擎名称：mysql / elasticsearch */
    String engineName();

    /**
     * 扫描时间范围内的日志，按批回调。
     *
     * @return 实际扫描条数
     */
    long scan(LocalDateTime start, LocalDateTime end, int maxScan, int batchSize,
              Consumer<List<AuditLog>> consumer);
}
