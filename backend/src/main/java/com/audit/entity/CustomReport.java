package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/** 自定义报表定义：数据源 + 维度 + 指标 + 过滤 + 分组 + 图表类型 */
@Data
public class CustomReport implements Serializable {
    private Long id;
    private String reportName;
    /** audit_log / alert_event */
    private String datasource;
    /** JSON 数组：分组维度字段 key */
    private String dimensionsJson;
    /** JSON 数组：指标 key（count/sum_risk/avg_risk/max_risk/distinct_user 等） */
    private String metricsJson;
    /** JSON：过滤条件 {startTime,endTime,level,keyword,...} */
    private String filtersJson;
    private String chartType;
    private String description;
    private Integer enabled;
    private String createdBy;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
    private Integer deleted;
}