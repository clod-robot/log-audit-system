package com.audit.mapper;

import com.audit.entity.CustomReport;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import java.util.List;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface CustomReportMapper extends BaseMapper<CustomReport> {

    /** 自定义报表列表（按创建时间倒序，可按名称模糊） */
    List<CustomReport> selectListFiltered(@Param("keyword") String keyword);
}
