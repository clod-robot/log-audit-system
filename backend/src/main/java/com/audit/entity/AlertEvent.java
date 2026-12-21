package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 安全告警事件实体
 */
@Data
public class AlertEvent implements Serializable {
    private Long id;

    private String eventId;

    /** 告警标题 */
    private String alertTitle;

    /** 告警类型：暴力破解/C&C通信/账号异常/自定义 */
    private String alertType;

    /** 威胁等级 1-5 */
    private Integer threatLevel;

    /** 规则ID */
    private Long ruleId;

    private String ruleName;

    /** 源IP */
    private String sourceIp;

    private String destIp;

    private String userName;

    /** 资产名称 */
    private String assetName;

    /** 风险分值 */
    private Integer riskScore;

    /** 地理位置 */
    private String geoCountry;

    private String geoCity;

    /** 原始日志摘要 */
    private String rawMessage;

    /** 状态 0未处理 1处理中 2已忽略 3已闭环 */
    private Integer status;

    /** 归并到的安全事件ID（R2 事件中心） */
    private Long incidentId;

    /** 人工反馈：TRUE_POSITIVE 真报 / FALSE_POSITIVE 误报 */
    private String feedback;

    private String feedbackBy;

    private java.time.LocalDateTime feedbackTime;

    /** 处置人 */
    private String handleBy;

    /** 处置备注 */
    private String handleRemark;

    private LocalDateTime eventTime;

    private LocalDateTime createTime;

    private Integer deleted;
}