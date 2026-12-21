package com.audit.entity;

import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 实体风险快照（R3）：每次重算覆盖写，保留最新实体风险分与可解释因子。
 * <p>entityType：USER / HOST / IP / ASSET；riskLevel：CRITICAL / HIGH / MEDIUM / LOW / INFO。</p>
 */
@Data
public class EntityRiskSnapshot implements Serializable {

    private Long id;
    private String entityType;
    private String entityValue;
    /** 综合风险分 0-100（各因子衰减后求和后截断） */
    private Integer riskScore;
    private String riskLevel;
    private Double alertScore;
    private Double iocScore;
    private Double behaviorScore;
    private Double responseScore;
    private Double propagationScore;
    /** 因子明细 JSON */
    private String factorsJson;
    private Integer alertCount;
    private Integer iocCount;
    private Integer anomalyCount;
    private Integer responseCount;
    private LocalDateTime lastSignalTime;
    /** 本次风险计算批次时间（同一批复算相同） */
    private LocalDateTime calcTime;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
    private Long deleted;
}
