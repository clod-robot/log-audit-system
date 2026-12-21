package com.audit.mapper;

import com.audit.entity.SoarNodeRun;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

@Mapper
public interface SoarNodeRunMapper extends BaseMapper<SoarNodeRun> {

    /** 一次执行的完整节点轨迹（按时间正序） */
    List<SoarNodeRun> listByExecution(@Param("executionId") Long executionId, @Param("limit") int limit);

    /** 某节点最近一次处于指定状态的记录（审批恢复时复用 WAITING_APPROVAL 记录） */
    SoarNodeRun selectLatestByStatus(@Param("executionId") Long executionId, @Param("nodeKey") String nodeKey,
                                     @Param("status") String status);

    /** 某节点最近一次记录（WAIT 恢复时复用 WAITING 记录） */
    SoarNodeRun selectLatest(@Param("executionId") Long executionId, @Param("nodeKey") String nodeKey);

    /** 某节点所有成功/完成记录（回滚补偿判断已执行节点） */
    List<SoarNodeRun> listByExecutionAndKey(@Param("executionId") Long executionId, @Param("nodeKey") String nodeKey);

    /** 批量逻辑删除某批执行下的节点轨迹（执行清理级联） */
    int logicalDeleteByExecutionIds(@Param("executionIds") List<Long> executionIds);
}
