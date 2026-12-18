package com.audit.mapper;

import com.audit.entity.ClusterHeartbeat;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.time.LocalDateTime;
import java.util.List;

@Mapper
public interface ClusterHeartbeatMapper extends BaseMapper<ClusterHeartbeat> {

    /** 清理某时间点之前的心跳历史（物理删除，表无 deleted 列） */
    int deleteOlderThan(@Param("before") LocalDateTime before);

    /** 最近心跳记录（可按节点过滤，按创建时间倒序） */
    List<ClusterHeartbeat> selectRecent(@Param("nodeCode") String nodeCode, @Param("limit") int limit);
}
