package com.audit.mapper;

import com.audit.entity.Incident;
import com.audit.mybatis.BaseMapper;
import com.audit.query.IncidentQuery;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

/**
 * 安全事件 Mapper（SQL 见 resources/mapper/IncidentMapper.xml）。
 */
@Mapper
public interface IncidentMapper extends BaseMapper<Incident> {

    /**
     * 查找可归并的开放事件：窗口内（last_alert_time >= since）状态为 NEW/IN_PROGRESS，
     * 且命中同一实体（源IP/账号/资产任一相同；告警无实体时不限制实体）
     * 与同一规则族或同一 ATT&CK 战术。
     */
    Incident findMergeCandidate(@Param("sourceIp") String sourceIp,
                                @Param("userName") String userName,
                                @Param("assetName") String assetName,
                                @Param("hasEntity") boolean hasEntity,
                                @Param("ruleFamily") String ruleFamily,
                                @Param("attackTactic") String attackTactic,
                                @Param("since") LocalDateTime since);

    /** 告警归并：递增告警数、推进最近告警时间、提升严重度与战术/实体补全 */
    int mergeAlert(@Param("id") Long id,
                   @Param("severity") Integer severity,
                   @Param("lastAlertTime") LocalDateTime lastAlertTime,
                   @Param("ruleFamily") String ruleFamily,
                   @Param("attackTactic") String attackTactic,
                   @Param("sourceIp") String sourceIp,
                   @Param("userName") String userName,
                   @Param("assetName") String assetName);

    /** 重新打开事件：清空闭环字段并置为目标状态 */
    int clearCloseInfo(@Param("id") Long id, @Param("status") String status);

    List<Incident> search(@Param("q") IncidentQuery q);

    long countSearch(@Param("q") IncidentQuery q);

    Incident searchByIdScoped(@Param("q") IncidentQuery q);

    /** 按状态统计（带数据范围与时间窗） */
    List<Map<String, Object>> countByStatus(@Param("q") IncidentQuery q);

    /** 按严重度统计 */
    List<Map<String, Object>> countBySeverity(@Param("q") IncidentQuery q);

    /** 超 SLA 未闭环数量 */
    long countOverdue(@Param("q") IncidentQuery q);

    /** 平均 MTTR（秒，已闭环/判误报事件：close_time - create_time） */
    Long avgMttrSeconds(@Param("q") IncidentQuery q);
}
