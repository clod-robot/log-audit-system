package com.audit.mapper;

import com.audit.entity.ScheduledSearch;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;
import java.time.LocalDateTime;
import java.util.List;

@Mapper
public interface ScheduledSearchMapper extends BaseMapper<ScheduledSearch> {
    /** 到点待执行列表（仅 web 进程调用）：next_run_at 到期且租约已过期 */
    List<ScheduledSearch> selectDue(@Param("now") LocalDateTime now, @Param("limit") int limit);
    /** 原子抢占：条件更新写入租约与抢占令牌，返回 1 才算抢到 */
    int claim(@Param("id") Long id, @Param("now") LocalDateTime now,
              @Param("leaseUntil") LocalDateTime leaseUntil, @Param("claimToken") String claimToken);
    /** 抢占后写回下次执行时间与本次执行时间，必须匹配 claimToken */
    int finish(@Param("id") Long id, @Param("claimToken") String claimToken,
               @Param("nextRunAt") LocalDateTime nextRunAt, @Param("now") LocalDateTime now);
    /** 抢占后失败/禁用：仅持有令牌者可禁用并释放租约 */
    int disableByClaim(@Param("id") Long id, @Param("claimToken") String claimToken, @Param("now") LocalDateTime now);
    List<ScheduledSearch> selectPage(@Param("offset") long offset, @Param("limit") long limit,
                                     @Param("owner") String owner, @Param("nodeCode") String nodeCode,
                                     @Param("denyAll") boolean denyAll);
    long countAll(@Param("owner") String owner, @Param("nodeCode") String nodeCode,
                  @Param("denyAll") boolean denyAll);
    /** REL-06：某保存检索下的定时任务数量（删除保存检索前检查依赖） */
    long countBySavedId(@Param("savedId") Long savedId);
    /** REL-06：列出孤儿定时任务（saved_id 已不存在/已删除） */
    List<ScheduledSearch> selectOrphans(@Param("limit") int limit);
}
