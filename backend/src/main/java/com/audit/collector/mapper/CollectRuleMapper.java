package com.audit.collector.mapper;

import com.audit.collector.entity.CollectRule;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

@Mapper
public interface CollectRuleMapper extends BaseMapper<CollectRule> {

    /** 全部启用的规则（定时扫描） */
    List<CollectRule> selectEnabled();

    /** 分页查询（名称模糊 + 云账号过滤） */
    List<CollectRule> searchPage(@Param("keyword") String keyword,
                                 @Param("cloudAccountId") Long cloudAccountId,
                                 @Param("offset") long offset,
                                 @Param("limit") long limit);

    long countSearch(@Param("keyword") String keyword,
                     @Param("cloudAccountId") Long cloudAccountId);
}
