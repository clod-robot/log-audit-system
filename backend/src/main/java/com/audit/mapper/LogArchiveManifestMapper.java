package com.audit.mapper;

import com.audit.entity.AuditLog;
import com.audit.entity.LogArchiveManifest;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.List;

/**
 * 归档清单 Mapper
 */
@Mapper
public interface LogArchiveManifestMapper extends BaseMapper<LogArchiveManifest> {

    /** 指定分区日期下未清理的归档（去重判断） */
    LogArchiveManifest selectByPartitionDateActive(@Param("day") LocalDate day);

    /** 按归档编号查询 */
    LogArchiveManifest selectByArchiveId(@Param("archiveId") String archiveId);

    /** 未清理的全部归档（按 id 升序，用于全量校验） */
    List<LogArchiveManifest> selectAllActiveOrderById();

    /** 全部归档（按 id 升序，用于汇总统计） */
    List<LogArchiveManifest> selectAllOrderById();

    /** 分页查询（可按键状态过滤，分区日期倒序） */
    List<LogArchiveManifest> searchPage(@Param("status") String status,
                                        @Param("offset") long offset,
                                        @Param("limit") long limit);

    long countSearch(@Param("status") String status);

    /** 指定分区日期已有清单数（生成归档序号） */
    long countByPartitionDate(@Param("day") LocalDate day);

    /** 最新一条清单的链哈希（无数据返回 null） */
    String selectLatestChainHash();

    /** 待备份归档：未清理且备份状态非 DONE（含 null），按 id 升序 */
    List<LogArchiveManifest> selectBackupCandidates();

    /** 待备份数量 */
    long countBackupPending();

    /** 备份完成数量 */
    long countBackupDone();

    /** 最近一次备份成功时间 */
    LocalDateTime selectLatestBackupTime();

    /** 未清理归档（按分区日期升序，留存概览） */
    List<LogArchiveManifest> selectActiveOrderByPartitionDate();

    /** 分区日期早于阈值且未清理的归档（留存清理） */
    List<LogArchiveManifest> selectExpiredBefore(@Param("cutoff") LocalDate cutoff);

    /**
     * 归档批次读取：按 id 游标增量拉取某时间窗内审计日志（id 升序）。
     * 归档清单 Mapper 承担归档流水线所需的日志批量读取，避免额外通用查询封装。
     */
    List<AuditLog> selectAuditLogBatch(@Param("start") LocalDateTime start,
                                       @Param("end") LocalDateTime end,
                                       @Param("lastId") long lastId,
                                       @Param("limit") int limit);
}
