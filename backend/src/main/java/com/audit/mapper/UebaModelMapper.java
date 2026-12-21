package com.audit.mapper;

import com.audit.entity.UebaModel;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

/** UEBA 模型元数据 Mapper（R3） */
@Mapper
public interface UebaModelMapper extends BaseMapper<UebaModel> {

    UebaModel selectByCode(@Param("modelCode") String modelCode);

    List<UebaModel> selectAllOrdered();
}
