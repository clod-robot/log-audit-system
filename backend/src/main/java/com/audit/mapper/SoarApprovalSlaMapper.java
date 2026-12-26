package com.audit.mapper;

import com.audit.entity.SoarApprovalSla;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.time.LocalDateTime;

@Mapper
public interface SoarApprovalSlaMapper extends BaseMapper<SoarApprovalSla> {

    SoarApprovalSla selectByApprovalId(@Param("approvalId") Long approvalId);

    /** BUG-02：原子抢占提醒资格（reminded_at IS NULL 时更新成功返回 1） */
    int markReminded(@Param("approvalId") Long approvalId, @Param("now") LocalDateTime now);

    /** BUG-02：原子抢占升级资格并固化升级通知对象快照 */
    int markEscalated(@Param("approvalId") Long approvalId, @Param("now") LocalDateTime now,
                      @Param("escalatedTo") String escalatedTo);
}
