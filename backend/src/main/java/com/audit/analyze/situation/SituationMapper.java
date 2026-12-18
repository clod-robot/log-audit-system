package com.audit.analyze.situation;

import com.audit.security.DataScopeHelper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;
import java.util.Map;

/**
 * 态势感知多维聚合查询：全部使用只读聚合 SQL，禁止拼接外部输入。
 *
 * <p>分级分权：日志类统计必须带 {@code scope}（SELF/NODE），否则普通用户可通过大屏
 * 统计值推断全量数据规模，与日志列表的行级过滤口径不一致。
 * 资产/归档清单表没有节点归属列，暂不参与范围收敛（见部署文档说明）。</p>
 */
@Mapper
public interface SituationMapper {

        Map<String, Object> archiveSummary();

        List<Map<String, Object>> retentionByVolume();

        List<Map<String, Object>> assetLevelDistribution();

        List<Map<String, Object>> assetLifecycleDistribution();

        /** 告警处置分布：告警表无部门列，SELF 模式按 user_name 过滤 */
        List<Map<String, Object>> alertHandlingDistribution(@Param("scope") DataScopeHelper.Scope scope);

        List<Map<String, Object>> latestCompliance();

        Map<String, Object> templateCount();

        Map<String, Object> reportRecordCount();

        Map<String, Object> onlineAgentCount();

        List<Map<String, Object>> topRiskAssets();

        /** 近 7 天留存趋势（按数据范围过滤） */
        List<Map<String, Object>> logRetentionTrend(@Param("scope") DataScopeHelper.Scope scope);

        /** 最早日志时间，用于计算留存天数（按数据范围过滤） */
        Map<String, Object> earliestLogTime(@Param("scope") DataScopeHelper.Scope scope);
}
