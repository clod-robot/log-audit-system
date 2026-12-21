package com.audit.mapper;

import com.audit.entity.SecurityRule;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

@Mapper
public interface SecurityRuleMapper extends BaseMapper<SecurityRule> {

    /** 规则总数 */
    long countAll();

    int incrementHitCount(@Param("id") Long id);

    /** 生效规则数 */
    long countEnabled();

    /** 内置规则数 */
    long countBuiltin();

    /** 幂等回填：给 ATT&CK 字段为空的规则按分类补映射（老库升级用） */
    int backfillAttackTactic();

    /** 按 ATT&CK 战术统计启用规则数 */
    List<java.util.Map<String, Object>> countByTactic();

    /** 按规则编码查询存活规则（Sigma 导入去重/更新用） */
    SecurityRule selectByCode(@Param("ruleCode") String ruleCode);

    /** 全部生效规则（规则引擎装载用） */
    List<SecurityRule> selectEnabled();

    /** 组合条件分页查询 */
    List<SecurityRule> searchPage(@Param("offset") long offset, @Param("limit") long limit,
                                  @Param("category") String category, @Param("ruleType") String ruleType,
                                  @Param("keyword") String keyword);

    /** 组合条件总数 */
    long countSearch(@Param("category") String category, @Param("ruleType") String ruleType,
                     @Param("keyword") String keyword);
}
