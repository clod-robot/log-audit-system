package com.audit.mapper;

import com.audit.entity.ScheduledSearchRun;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import java.time.LocalDateTime;
import java.util.List;

@Mapper
public interface ScheduledSearchRunMapper extends BaseMapper<ScheduledSearchRun> {
    List<ScheduledSearchRun> selectByScheduled(@Param("scheduledId") Long scheduledId,
                                               @Param("offset") long offset, @Param("limit") long limit);
    long countByScheduled(@Param("scheduledId") Long scheduledId);
    /** 当天是否已为该定时任务生成过告警（兼容旧逻辑） */
    long countAlertSince(@Param("scheduledId") Long scheduledId, @Param("since") LocalDateTime since);
    /** REL-06：清理早于保留期的留痕，返回删除条数 */
    int deleteOlderThan(@Param("cutoff") LocalDateTime cutoff, @Param("limit") int limit);
}
