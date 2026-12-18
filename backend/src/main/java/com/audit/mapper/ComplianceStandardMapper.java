package com.audit.mapper;

import com.audit.entity.ComplianceStandard;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import java.util.List;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface ComplianceStandardMapper extends BaseMapper<ComplianceStandard> {

    /** 全部标准（按编码升序） */
    List<ComplianceStandard> selectAllOrdered();

    /** 按标准编码查询 */
    ComplianceStandard selectByCode(@Param("standardCode") String standardCode);

    /** 标准编码计数（幂等装载判重用） */
    long countByCode(@Param("standardCode") String standardCode);
}
