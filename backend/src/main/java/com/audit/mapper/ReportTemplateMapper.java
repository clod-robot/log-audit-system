package com.audit.mapper;

import com.audit.entity.ReportTemplate;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import java.util.List;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface ReportTemplateMapper extends BaseMapper<ReportTemplate> {

    /** 模板目录分页（enabled=1，多维筛选） */
    List<ReportTemplate> selectEnabledPage(@Param("offset") long offset, @Param("limit") long limit,
                                           @Param("standardCode") String standardCode,
                                           @Param("reportType") String reportType,
                                           @Param("period") String period, @Param("scope") String scope,
                                           @Param("keyword") String keyword);

    /** 模板目录分页总数 */
    long countEnabledPage(@Param("standardCode") String standardCode, @Param("reportType") String reportType,
                          @Param("period") String period, @Param("scope") String scope,
                          @Param("keyword") String keyword);

    /** 按模板编码查询 */
    ReportTemplate selectByCode(@Param("templateCode") String templateCode);

    /** 全部模板编码（幂等装载判重用） */
    List<String> selectAllCodes();
}
