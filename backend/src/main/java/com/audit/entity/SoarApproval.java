package com.audit.entity;

import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/** SOAR 审批记录：高危动作自动拦截审批或显式 APPROVAL 节点产生 */
@Data
public class SoarApproval implements Serializable {

    public static final String STATUS_PENDING = "PENDING";
    public static final String STATUS_APPROVED = "APPROVED";
    public static final String STATUS_REJECTED = "REJECTED";
    public static final String STATUS_EXPIRED = "EXPIRED";
    public static final String STATUS_CANCELLED = "CANCELLED";

    private Long id;

    private Long executionId;

    private Long nodeRunId;

    private String nodeKey;

    private String playbookCode;

    private String actionName;

    /** 操作对象（IP / 账号 / 主机） */
    private String target;

    private String reason;

    private String riskLevel;

    /** PENDING / APPROVED / REJECTED / EXPIRED / CANCELLED */
    private String status;

    private String requestedBy;

    private String decidedBy;

    private String decideRemark;

    private LocalDateTime decideTime;

    private LocalDateTime expireTime;

    private LocalDateTime createTime;

    private LocalDateTime updateTime;

    private Long deleted;
}
