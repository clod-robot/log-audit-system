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

    List<Map<String, Object>> statusStats(@Param("from") LocalDateTime from);

    /** 批量逻辑删除某批执行下的审批记录（执行清理级联） */
    int logicalDeleteByExecutionIds(@Param("executionIds") List<Long> executionIds);
}
