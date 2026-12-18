package com.audit.mapper;

import com.audit.entity.AlertPolicy;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;

import java.util.List;

@Mapper
public interface AlertPolicyMapper extends BaseMapper<AlertPolicy> {

    /** 全部告警策略（按创建时间倒序） */
    List<AlertPolicy> selectAllOrderByCreateTimeDesc();

    /** 已启用的告警策略 */
    List<AlertPolicy> selectEnabled();

    /** 策略总数 */
    long countAll();
}
