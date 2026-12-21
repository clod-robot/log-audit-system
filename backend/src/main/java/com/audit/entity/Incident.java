package com.audit.entity;

import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 安全事件（Incident/Case）：告警按「同实体 / 同规则族 / 同 ATT&CK 战术」在时间窗内归并而成，
 * 具备状态机（NEW → IN_PROGRESS → CLOSED / FALSE_POSITIVE）、责任人、SLA 截止时间与时间线。
 */
@Data
public class Incident implements Serializable {

    private Long id;

    /** 事件编号 INC-yyyyMMdd-xxxxxx */
    private String incidentNo;

    /** 事件标题（取首条告警标题） */
    private String title;

    /** 严重度 1-5（取归并告警的最高等级） */
    private Integer severity;

    /** 状态：NEW / IN_PROGRESS / CLOSED / FALSE_POSITIVE */
    private String status;

    /** 责任人 */
    private String assignee;

    /** 规则族（告警类型） */
    private String ruleFamily;

    /** ATT&CK 战术 */
    private String attackTactic;

    /** 主实体：源IP */
    private String sourceIp;

    /** 主实体：账号 */
    private String userName;

    /** 主实体：资产 */
    private String assetName;

    /** 归并告警数 */
    private Integer alertCount;

    private LocalDateTime firstAlertTime;

    private LocalDateTime lastAlertTime;

    /** SLA 截止时间 */
    private LocalDateTime slaDueTime;

    private String closeRemark;

    private String closedBy;

    private LocalDateTime closeTime;

    private LocalDateTime createTime;

    private LocalDateTime updateTime;

    private Long deleted;
}
