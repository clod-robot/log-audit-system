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

    // ===== 兼容既有调用（无数据范围） =====

    List<Map<String, Object>> countByLevel();

    List<Map<String, Object>> countByType();

    List<Map<String, Object>> countByGeo();

    List<Map<String, Object>> countByHour(@Param("from") LocalDateTime from);
}
