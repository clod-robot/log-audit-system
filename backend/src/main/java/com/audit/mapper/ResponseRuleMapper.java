package com.audit.mapper;

import com.audit.entity.ResponseRule;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;

import java.util.List;

@Mapper
public interface ResponseRuleMapper extends BaseMapper<ResponseRule> {

    /** 全量策略列表（按创建时间倒序） */
    List<ResponseRule> selectAllOrderedByCreateDesc();

    /** 自动执行且启用的策略列表 */
    List<ResponseRule> selectAutoEnabled();

    long countAll();

    /** 启用且自动执行的策略数 */
    long countEnabledAuto();
}
