package com.audit.mapper;

import com.audit.entity.ThreatFeed;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

@Mapper
public interface ThreatFeedMapper extends BaseMapper<ThreatFeed> {

    /** 按编码查询 */
    ThreatFeed selectByCode(@Param("feedCode") String feedCode);

    /** 全部启用的情报源（定时拉取用） */
    List<ThreatFeed> selectEnabled();

    /** 全部情报源 */
    List<ThreatFeed> selectAll();

    /** 更新拉取结果状态 */
    int updatePullResult(@Param("id") Long id, @Param("time") java.time.LocalDateTime time,
                         @Param("status") String status, @Param("count") int count);
}
