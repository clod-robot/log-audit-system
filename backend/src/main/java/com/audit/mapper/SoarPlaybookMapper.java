package com.audit.mapper;

import com.audit.entity.SoarPlaybook;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

@Mapper
public interface SoarPlaybookMapper extends BaseMapper<SoarPlaybook> {

    SoarPlaybook selectByCode(@Param("code") String playbookCode);

    List<SoarPlaybook> selectAllOrdered();

    /** 启用且自动执行的剧本 */
    List<SoarPlaybook> selectAutoEnabled();

    long countAll();

    long countEnabled();
}
