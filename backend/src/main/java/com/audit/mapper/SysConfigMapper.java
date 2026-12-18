package com.audit.mapper;

import com.audit.entity.SysConfig;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import java.util.List;
import org.apache.ibatis.annotations.Param;

/**
 * 系统配置 Mapper
 */
@Mapper
public interface SysConfigMapper extends BaseMapper<SysConfig> {

    /** 全部配置项 */
    List<SysConfig> selectAll();

    /** 按配置键查询 */
    SysConfig selectByKey(@Param("configKey") String configKey);

    /** 配置项总数 */
    long countAll();
}
