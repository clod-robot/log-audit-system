package com.audit.mapper;

import com.audit.entity.AuditLog;
import com.audit.mybatis.BaseMapper;
import com.audit.query.AuditLogQuery;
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
