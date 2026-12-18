package com.audit.mapper;

import com.audit.entity.ComplianceCheck;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import java.util.List;
import org.apache.ibatis.annotations.Param;

@Mapper
public interface ComplianceCheckMapper extends BaseMapper<ComplianceCheck> {

    /** 某标准下全部生效检查项（按 check_code 升序） */
    List<ComplianceCheck> selectEnabledByStandard(@Param("standardCode") String standardCode);

    /** 生效检查项总数 */
    long countEnabled();

    /** 某标准下生效检查项数 */
    long countEnabledByStandard(@Param("standardCode") String standardCode);

    /** 检查项编码计数（幂等装载判重用） */
    long countByCheckCode(@Param("checkCode") String checkCode);

    /** 检查项分页（按域/关键词筛选） */
    List<ComplianceCheck> searchPage(@Param("offset") long offset, @Param("limit") long limit,
                                     @Param("standardCode") String standardCode,
                                     @Param("domain") String domain, @Param("keyword") String keyword);

    /** 检查项分页总数 */
    long countSearchPage(@Param("standardCode") String standardCode, @Param("domain") String domain,
                         @Param("keyword") String keyword);

    /** 合规控制域列表（去重） */
    List<String> selectDomains(@Param("standardCode") String standardCode);
}
