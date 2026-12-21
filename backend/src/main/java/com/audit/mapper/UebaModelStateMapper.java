package com.audit.mapper;

import com.audit.entity.UebaModelState;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

/** UEBA 模型状态 Mapper（R3） */
@Mapper
public interface UebaModelStateMapper extends BaseMapper<UebaModelState> {

    UebaModelState selectOne(@Param("modelCode") String modelCode,
                             @Param("entityType") String entityType,
                             @Param("entityValue") String entityValue,
                             @Param("feature") String feature,
                             @Param("bucket") String bucket);

    /** 某主体在某模型下的状态条数（判断主机/用户是否已建模） */
    long countByEntity(@Param("modelCode") String modelCode,
                       @Param("entityType") String entityType,
                       @Param("entityValue") String entityValue);

    /** 批量 upsert（唯一键 model_code + entity_type + entity_value + feature + bucket + deleted） */
    int batchUpsert(@Param("list") List<UebaModelState> list);

    /** 全量重建某模型状态前清空（派生数据，可重建） */
    int deleteByModel(@Param("modelCode") String modelCode);

    /** 模型状态分页（审计/巡检） */
    List<UebaModelState> selectPageStates(@Param("modelCode") String modelCode,
                                          @Param("keyword") String keyword,
                                          @Param("offset") long offset,
                                          @Param("limit") long limit);

    long countStates(@Param("modelCode") String modelCode,
                     @Param("keyword") String keyword);
}
