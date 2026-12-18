package com.audit.mapper;

import com.audit.entity.ResponseAction;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

@Mapper
public interface ResponseActionMapper extends BaseMapper<ResponseAction> {

    /** 全量动作列表（按创建时间倒序） */
    List<ResponseAction> selectAllOrderedByCreateDesc();

    long countAll();

    /** 按启用状态计数 */
    long countEnabled(@Param("enabled") Integer enabled);
}
