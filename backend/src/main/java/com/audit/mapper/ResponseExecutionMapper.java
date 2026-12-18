package com.audit.mapper;

import com.audit.entity.ResponseExecution;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

@Mapper
public interface ResponseExecutionMapper extends BaseMapper<ResponseExecution> {

    /** 分页查询（状态/触发类型，按创建时间倒序） */
    List<ResponseExecution> selectPageExecutions(@Param("status") Integer status,
                                                 @Param("triggerType") String triggerType,
                                                 @Param("offset") long offset,
                                                 @Param("limit") long limit);

    /** 分页计数 */
    long countExecutions(@Param("status") Integer status, @Param("triggerType") String triggerType);

    long countAll();

    /** 按执行状态计数（0 失败 / 1 成功） */
    long countByStatus(@Param("status") Integer status);
}
