package com.audit.mapper;

import com.audit.entity.SoarApproval;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

@Mapper
public interface SoarApprovalMapper extends BaseMapper<SoarApproval> {

    List<SoarApproval> page(@Param("status") String status, @Param("executionId") Long executionId,
                            @Param("offset") long offset, @Param("limit") long limit,
                            @Param("scope") com.audit.security.DataScopeHelper.Scope scope);

    long countPage(@Param("status") String status, @Param("executionId") Long executionId,
                   @Param("scope") com.audit.security.DataScopeHelper.Scope scope);

    /** 已过期未处理的审批 */
    List<SoarApproval> selectExpired(@Param("now") LocalDateTime now, @Param("limit") int limit);

    /** 某执行某节点待审批记录 */
    SoarApproval selectPending(@Param("executionId") Long executionId, @Param("nodeKey") String nodeKey);

    long countPending();

    /** G8 SLA 扫描：待审批且带截止时间的记录（按截止时间升序） */
    List<SoarApproval> selectPendingWithDeadline(@Param("limit") int limit);

    /** G8 超时升级：CAS 延长截止时间并追加升级说明（仅 PENDING 且 expire_time 未被并发修改时生效） */
    int extendExpire(@Param("id") Long id, @Param("expireTime") LocalDateTime expireTime,
                     @Param("remark") String remark, @Param("expectedExpire") LocalDateTime expectedExpire);

    List<Map<String, Object>> statusStats(@Param("from") LocalDateTime from);

    /** 批量逻辑删除某批执行下的审批记录（执行清理级联） */
    int logicalDeleteByExecutionIds(@Param("executionIds") List<Long> executionIds);
}
