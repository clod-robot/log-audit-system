package com.audit.mapper;

import com.audit.entity.AlertEvent;
import com.audit.mybatis.BaseMapper;
import com.audit.query.AlertEventQuery;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

/**
 * 告警 Mapper。SQL 全部位于 resources/mapper/AlertEventMapper.xml。
 */
@Mapper
public interface AlertEventMapper extends BaseMapper<AlertEvent> {

    List<AlertEvent> search(@Param("q") AlertEventQuery q);

    long countSearch(@Param("q") AlertEventQuery q);

    AlertEvent searchByIdScoped(@Param("q") AlertEventQuery q);

    long countAll(@Param("q") AlertEventQuery q);

    long countByStatus(@Param("q") AlertEventQuery q);

    /** 时间窗计数（q.from 起，可叠加 status/threatLevel/alertType/scope 条件） */
    long countSince(@Param("q") AlertEventQuery q);

    /** 时间窗内按类型聚合 */
    List<Map<String, Object>> countByTypeSince(@Param("q") AlertEventQuery q);

    List<Map<String, Object>> countByLevelScoped(@Param("q") AlertEventQuery q);

    List<Map<String, Object>> countByTypeScoped(@Param("q") AlertEventQuery q);

    List<Map<String, Object>> countByGeoScoped(@Param("q") AlertEventQuery q);

    List<Map<String, Object>> countByHourScoped(@Param("q") AlertEventQuery q);

    // ===== R2 误报治理 =====

    /** 反馈统计：总数/真报/误报/平均 MTTD（秒，event_time→create_time） */
    Map<String, Object> feedbackStats(@Param("q") AlertEventQuery q);

    /** 按规则统计告警量、真报、误报（TOP 规则，按总量倒序） */
    List<Map<String, Object>> ruleGovernance(@Param("q") AlertEventQuery q, @Param("limit") int limit);

    /** 按事件查询关联告警（详情页证据链，最多 200 条） */
    List<AlertEvent> selectByIncident(@Param("incidentId") Long incidentId);

    /** 事件闭环/判误报时同步关联告警状态 */
    int updateStatusByIncident(@Param("incidentId") Long incidentId, @Param("status") int status,
                               @Param("feedback") String feedback, @Param("feedbackBy") String feedbackBy);

    // ===== R3 实体风险 =====

    /** 时间窗内告警信号（按创建时间过滤，倒序，上限 limit） */
    List<AlertEvent> selectRiskSignals(@Param("from") LocalDateTime from, @Param("limit") int limit);

    // ===== 兼容既有调用（无数据范围） =====

    List<Map<String, Object>> countByLevel();

    List<Map<String, Object>> countByType();

    List<Map<String, Object>> countByGeo();

    List<Map<String, Object>> countByHour(@Param("from") LocalDateTime from);
}
