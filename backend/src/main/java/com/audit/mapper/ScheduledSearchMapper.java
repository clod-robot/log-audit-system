package com.audit.mapper;

import com.audit.entity.ScheduledSearch;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import java.time.LocalDateTime;
import java.util.List;

@Mapper
public interface ScheduledSearchMapper extends BaseMapper<ScheduledSearch> {
    /** 到点待执行列表（仅 web 进程调用） */
    List<ScheduledSearch> selectDue(@Param("now") LocalDateTime now, @Param("limit") int limit);
    /** 原子抢占：只有 next_run_at<=now 且 enabled=1 的未删除记录可抢到 */
    int claim(@Param("id") Long id, @Param("now") LocalDateTime now);
    /** 抢占后写回下次执行时间与本次执行时间 */
    int finish(@Param("id") Long id, @Param("nextRunAt") LocalDateTime nextRunAt, @Param("now") LocalDateTime now);
    List<ScheduledSearch> selectPage(@Param("offset") long offset, @Param("limit") long limit);
    long countAll();
}
