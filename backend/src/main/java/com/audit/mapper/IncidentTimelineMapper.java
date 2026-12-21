package com.audit.mapper;

import com.audit.entity.IncidentTimeline;
import com.audit.mybatis.BaseMapper;
import org.apache.ibatis.annotations.Mapper;
import org.apache.ibatis.annotations.Param;

import java.util.List;

/** 事件时间线 Mapper（只增不改，不可变留痕）。 */
@Mapper
public interface IncidentTimelineMapper extends BaseMapper<IncidentTimeline> {

    List<IncidentTimeline> listByIncident(@Param("incidentId") Long incidentId);
}
