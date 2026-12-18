package com.audit.mapper;

import com.audit.entity.AssetLifecycleLog;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

@Mapper
public interface AssetLifecycleLogMapper extends BaseMapper<AssetLifecycleLog> {

    /** 最近某类动作记录（按创建时间倒序） */
    List<AssetLifecycleLog> selectRecentByAction(@Param("action") String action, @Param("limit") int limit);

    /** 某资产最近生命周期记录（按创建时间倒序） */
    List<AssetLifecycleLog> selectRecentByAssetId(@Param("assetId") Long assetId, @Param("limit") int limit);
}
