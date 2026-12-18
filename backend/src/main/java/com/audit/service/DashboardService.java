package com.audit.service;

import java.util.List;
import java.util.Map;

public interface DashboardService {
    /** 大屏总览数据 */
    Map<String, Object> overview();

    /** 日志趋势（最近N小时） */
    Map<String, Object> logTrend(int hours);

    /** 威胁等级分布（严重/高危/中危/低危/信息） */
    List<Map<String, Object>> attackDistribution();

    /** 告警类型 TOP10 */
    List<Map<String, Object>> alertTypeDistribution();

    /** 攻击来源国家 TOP8 */
    List<Map<String, Object>> geoDistribution();
}
