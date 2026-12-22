package com.audit.mapper;

import com.audit.entity.AuditLog;
import com.audit.mybatis.BaseMapper;
import com.audit.query.AuditLogQuery;
import com.audit.search.pipe.PipeModel;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

/**
 * 审计日志 Mapper。所有 SQL 均定义在 resources/mapper/AuditLogMapper.xml，
 * 组合条件通过 {@link AuditLogQuery} 传参，由 XML 动态拼装（参数绑定，无字符串拼接）。
 */
@Mapper
public interface AuditLogMapper extends BaseMapper<AuditLog> {

    /** 批量插入（Kafka 批量落库，调用方负责补齐 id/create_time/deleted） */
    int insertBatch(@Param("list") List<AuditLog> list);

    /** 批量插入「重复项」：event_id 命中已有记录时累加 repeat_count 并推进 last_time */
    int insertBatchAggregated(@Param("list") List<AuditLog> list);

    /** 组合检索（分页，含数据范围行级过滤） */
    List<AuditLog> search(@Param("q") AuditLogQuery q);

    /** 组合检索总数 */
    long countSearch(@Param("q") AuditLogQuery q);

    /**
     * 字段 TopN 聚合（/logs/aggregate 版本A实现）。与检索共用同一 WHERE（含数据范围过滤），
     * field 必须先经 {@code LogAggregateSupport.normalizeField} 白名单校验，XML 内按字段名 choose 列，杜绝拼接。
     * 返回列：val（字段值）、cnt（条数）。
     */
    List<Map<String, Object>> aggregateByField(@Param("q") AuditLogQuery q,
                                               @Param("field") String field,
                                               @Param("limit") int limit);

    /**
     * R5 类 SPL 管道（版本A）：扫描白名单字段行，叠加管道 where/search 条件与数据范围；
     * 字段名在 XML 内按白名单 choose 固定列名，值全部 #{...} 绑定。
     * 返回列与 ES 侧 _source 对齐：id/logTime/logType/sourceIp/destIp/userName/hostName/
     * eventCategory/eventName/threatLevel/riskScore/parseStatus/vendor/product/protocol。
     */
    List<Map<String, Object>> pipeScan(@Param("q") AuditLogQuery q,
                                       @Param("filters") List<PipeModel.Condition> filters,
                                       @Param("limit") int limit);

    /**
     * R5 类 SPL 管道（版本A）：stats 聚合下推为 GROUP BY + 聚合函数。
     * 返回 val（分组键，多字段用 | 拼接）、cnt（条数）、metric（sum/avg/min/max 结果；count 时为 null）。
     */
    List<Map<String, Object>> pipeAggregate(@Param("q") AuditLogQuery q,
                                            @Param("filters") List<PipeModel.Condition> filters,
                                            @Param("groups") List<String> groups,
                                            @Param("func") String func,
                                            @Param("aggField") String aggField,
                                            @Param("limit") int limit);

    /**
     * R2 规则回测：按 (log_time, id) 键集顺序扫描时间范围内的日志（只读）。
     * afterTime/afterId 为空表示从头开始；返回按 log_time ASC, id ASC。
     */
    List<AuditLog> scanTimeRange(@Param("start") LocalDateTime start,
                                 @Param("end") LocalDateTime end,
                                 @Param("afterTime") LocalDateTime afterTime,
                                 @Param("afterId") Long afterId,
                                 @Param("limit") int limit);

    /** 事件时间轴（按时间正序，最多 500 条） */
    List<AuditLog> searchTimeline(@Param("q") AuditLogQuery q);

    /** 按 id 查询并校验数据范围（防止按 id 枚举越权读原文） */
    AuditLog searchByIdScoped(@Param("q") AuditLogQuery q);

    /** 全量计数（含数据范围） */
    long countAll(@Param("q") AuditLogQuery q);

    /** 从某时间点起的计数（q.startTime） */
    long countSince(@Param("q") AuditLogQuery q);

    /** 按小时聚合（大屏趋势，q.startTime 为起点） */
    List<Map<String, Object>> countByHourScoped(@Param("q") AuditLogQuery q);

    /** 游标分页扫描（ES 索引重建用）：id > lastId 顺序读取，避免深分页 OFFSET 退化 */
    List<AuditLog> scanAfter(@Param("lastId") long lastId, @Param("limit") int limit);

    /** 当前未删除日志的最大主键（重建时作为固定上界，避免持续写入导致扫描不收敛；空表返回 null） */
    Long selectMaxId();

    // ============ 行为基线建模聚合查询（14 天窗口） ============

    List<Map<String, Object>> countByHour(@Param("from") LocalDateTime from);

    List<Map<String, Object>> userHourHistogram(@Param("from") LocalDateTime from);

    List<Map<String, Object>> userIpDistribution(@Param("from") LocalDateTime from);

    List<Map<String, Object>> userDailyCount(@Param("from") LocalDateTime from);

    List<Map<String, Object>> assetDailyCount(@Param("from") LocalDateTime from);

    long countByUserSince(@Param("userName") String userName, @Param("from") LocalDateTime from);

    long countByHostSince(@Param("hostName") String hostName, @Param("from") LocalDateTime from);
}
