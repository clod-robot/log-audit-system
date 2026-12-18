package com.audit.collector.mapper;

import com.audit.collector.entity.CollectAgent;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

@Mapper
public interface CollectAgentMapper extends BaseMapper<CollectAgent> {

    /** 按业务 agentId 查询（逻辑删除过滤，最多一条） */
    CollectAgent selectByAgentId(@Param("agentId") String agentId);

    /** 累加已上报日志条数 */
    int incrementLogCount(@Param("id") Long id, @Param("delta") long delta);

    /** 分页查询（关键词模糊匹配名称/IP/主机名/agentId） */
    List<CollectAgent> searchPage(@Param("keyword") String keyword,
                                  @Param("status") Integer status,
                                  @Param("offset") long offset,
                                  @Param("limit") long limit);

    long countSearch(@Param("keyword") String keyword,
                     @Param("status") Integer status);
}
