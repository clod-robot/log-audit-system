package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/** 报表模板（标准 × 报告类型 × 周期 × 统计范围的矩阵，1000+） */
@Data
public class ReportTemplate implements Serializable {
    private Long id;
    /** RPT-DJCP20-SITREP-DAY-ALL */
    private String templateCode;
    private String templateName;
    private String standardCode;
    /** 安全态势分析/事件统计/合规审计/... */
    private String reportType;
    /** DAY/WEEK/MONTH */
    private String period;
    /** ALL/ZONE/SYSTEM/ASSET/VENDOR */
    private String scope;
    private String description;
    private Integer enabled;
    private Integer builtin;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
    private Long deleted;
}