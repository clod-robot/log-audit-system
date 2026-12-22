package com.audit.mapper;

import com.audit.entity.SoarExecution;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

@Mapper
public interface SoarExecutionMapper extends BaseMapper<SoarExecution> {

    List<SoarExecution> page(@Param("status") String status, @Param("playbookCode") String playbookCode,
                             @Param("alertId") Long alertId, @Param("dryRun") Integer dryRun,
                             @Param("offset") long offset, @Param("limit") long limit,
                             @Param("scope") com.audit.security.DataScopeHelper.Scope scope);

    long countPage(@Param("status") String status, @Param("playbookCode") String playbookCode,
                   @Param("alertId") Long alertId, @Param("dryRun") Integer dryRun,
                   @Param("scope") com.audit.security.DataScopeHelper.Scope scope);

    /** WAIT 节点到期待恢复的执行 */
    List<SoarExecution> selectDueWaits(@Param("now") LocalDateTime now, @Param("limit") int limit);

    /** 执行级超时的活跃执行 */
    List<SoarExecution> selectDueTimeouts(@Param("now") LocalDateTime now, @Param("limit") int limit);

    /** 取消 WAIT 恢复标记（仅清空 resume_at，updateById 无法写 null）；仅当 resume_at 非空时返回 1，兼作多实例抢占 */
    int clearResumeAt(@Param("id") Long id);

    /**
     * 原子认领执行超时：仅当执行仍活跃（RUNNING/WAITING/WAITING_APPROVAL）且 deadline 已到，
     * 置 FAILED 并返回 1；并发/多实例场景下只有一个调用方成功（B2 防重）。
     */
    int claimTimeout(@Param("id") Long id, @Param("now") LocalDateTime now);

    /** 某剧本的非终态执行数（删除剧本前校验，B5） */
    long countActiveByPlaybook(@Param("playbookId") Long playbookId);

    /** 按状态统计与平均耗时 */
    List<Map<String, Object>> statusStats(@Param("from") LocalDateTime from);

    long countActive();

    /** 已终态且最后更新早于 cutoff 的执行 id（清理用，按更新时间升序） */
    List<Long> selectTerminalIdsBefore(@Param("cutoff") LocalDateTime cutoff, @Param("limit") int limit);

    /** 批量逻辑删除执行（deleted = id） */
    int logicalDeleteByIds(@Param("ids") List<Long> ids);
}
