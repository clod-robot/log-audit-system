package com.audit.mapper;

import com.audit.entity.SecurityRule;
import com.audit.entity.SecurityScenario;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

@Mapper
public interface SecurityScenarioMapper extends BaseMapper<SecurityScenario> {

    /** 按场景编码查询（编码唯一） */
    SecurityScenario selectByScenarioCode(@Param("scenarioCode") String scenarioCode);

    /** 全量场景列表 */
    List<SecurityScenario> selectAll();

    /** 内置场景计数 */
    long countBuiltin();

    /** 分页查询（分类/关键词，按场景编码升序） */
    List<SecurityScenario> selectPageScenarios(@Param("category") String category,
                                               @Param("keyword") String keyword,
                                               @Param("offset") long offset,
                                               @Param("limit") long limit);

    /** 分页计数 */
    long countScenarios(@Param("category") String category, @Param("keyword") String keyword);

    // ===== 映射规则（security_rule 表）辅助查询：供场景启停联动与 CIS 规则加载 =====

    /** 按规则编码查询映射规则 */
    SecurityRule selectMappedRuleByCode(@Param("ruleCode") String ruleCode);

    /** 按编码前缀计数 */
    long countRulesByCodePrefix(@Param("prefix") String prefix);

    /** 按编码前缀删除（清理历史异常编码） */
    int deleteRulesByCodePrefix(@Param("prefix") String prefix);

    /** CIS 规则分页（编码前缀固定 CIS-，按编码升序） */
    List<SecurityRule> selectCisRules(@Param("keyword") String keyword,
                                      @Param("enabled") Integer enabled,
                                      @Param("offset") long offset,
                                      @Param("limit") long limit);

    /** CIS 规则分页计数 */
    long countCisRules(@Param("keyword") String keyword, @Param("enabled") Integer enabled);
}
