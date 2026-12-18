package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/** 合规评估快照（每次动态评估留痕，供趋势对比） */
@Data
public class ComplianceAssessment implements Serializable {
    private Long id;
    private String standardCode;
    private Integer score;
    private Integer totalChecks;
    private Integer autoChecks;
    private Integer compliantCount;
    private Integer nonCompliantCount;
    private Integer pendingCount;
    /** 逐项评估明细 JSON */
    private String resultJson;
    private String createdBy;
    private LocalDateTime createTime;
    private Integer deleted;
}