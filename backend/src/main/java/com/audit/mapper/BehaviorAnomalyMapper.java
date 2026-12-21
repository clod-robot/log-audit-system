package com.audit.mapper;

import com.audit.entity.BehaviorAnomaly;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

@Mapper
public interface BehaviorAnomalyMapper extends BaseMapper<BehaviorAnomaly> {

    /** 分页查询（状态/维度/关键词，按偏离分+事件时间倒序） */
    List<BehaviorAnomaly> selectPageAnomalies(@Param("status") Integer status,
                                              @Param("dimension") String dimension,
                                              @Param("keyword") String keyword,
                                              @Param("offset") long offset,
                                              @Param("limit") long limit);

    /** 分页计数 */
    long countAnomalies(@Param("status") Integer status,
                        @Param("dimension") String dimension,
                        @Param("keyword") String keyword);

    long countAll();

    long countByStatus(@Param("status") Integer status);

    /** R3 实体风险：时间窗内异常（按创建时间过滤，倒序） */
    List<BehaviorAnomaly> selectSince(@Param("from") java.time.LocalDateTime from, @Param("limit") int limit);

    /** 高风险异常计数（偏离分 >= minScore） */
    long countByMinScore(@Param("minScore") int minScore);
}
