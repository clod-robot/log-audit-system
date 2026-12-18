package com.audit.mapper;

import com.audit.entity.ReportRecord;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import java.util.List;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface ReportRecordMapper extends BaseMapper<ReportRecord> {

    /** 生成/导出历史分页（按创建时间倒序） */
    List<ReportRecord> selectPageAll(@Param("offset") long offset, @Param("limit") long limit);

    /** 生成/导出历史总数 */
    long countAll();
}
