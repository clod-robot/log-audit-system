package com.audit.collector.mapper;

import com.audit.collector.entity.CloudResource;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

@Mapper
public interface CloudResourceMapper extends BaseMapper<CloudResource> {

    /** 按云账号 + 区域 + 实例 ID 定位资源（发现幂等判断） */
    CloudResource selectByAccountRegionInstance(@Param("cloudAccountId") Long cloudAccountId,
                                                @Param("region") String region,
                                                @Param("instanceId") String instanceId);

    /** 分页查询（按账号/产品/采集状态过滤，最近发现时间倒序） */
    List<CloudResource> searchPage(@Param("cloudAccountId") Long cloudAccountId,
                                   @Param("productCode") String productCode,
                                   @Param("collectStatus") Integer collectStatus,
                                   @Param("offset") long offset,
                                   @Param("limit") long limit);

    long countSearch(@Param("cloudAccountId") Long cloudAccountId,
                     @Param("productCode") String productCode,
                     @Param("collectStatus") Integer collectStatus);
}
