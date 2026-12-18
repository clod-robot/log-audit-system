package com.audit.collector.mapper;

import com.audit.collector.entity.CloudAccount;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;

import java.util.List;

@Mapper
public interface CloudAccountMapper extends BaseMapper<CloudAccount> {

    /** 全部云账号（按创建时间倒序） */
    List<CloudAccount> selectAllOrderByCreateTimeDesc();
}
