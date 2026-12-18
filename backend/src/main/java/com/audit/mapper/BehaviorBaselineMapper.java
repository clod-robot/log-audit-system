package com.audit.mapper;

import com.audit.entity.BehaviorBaseline;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

@Mapper
public interface BehaviorBaselineMapper extends BaseMapper<BehaviorBaseline> {

    /** 主体+维度唯一查询（基线 upsert 用） */
    BehaviorBaseline selectBySubjectDimension(@Param("subjectType") String subjectType,
                                              @Param("subjectKey") String subjectKey,
                                              @Param("dimension") String dimension);

    /** 分页查询（列表页不取 baseline_json） */
    List<BehaviorBaseline> selectPageBaselines(@Param("subjectType") String subjectType,
                                               @Param("dimension") String dimension,
                                               @Param("keyword") String keyword,
                                               @Param("offset") long offset,
                                               @Param("limit") long limit);

    /** 分页计数 */
    long countBaselines(@Param("subjectType") String subjectType,
                        @Param("dimension") String dimension,
                        @Param("keyword") String keyword);

    /** 基线总数（表无 deleted 列） */
    long countAll();

    /** 按主体类型计数 */
    long countBySubjectType(@Param("subjectType") String subjectType);

    /** 最近一次训练的基线（取 last_train_time 最大） */
    BehaviorBaseline selectLatestTrained();
}
