package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 异常行为事件实体（偏离基线的异常行为）
 */
@Data
public class BehaviorAnomaly implements Serializable {
    private Long id;

    /** 主体类型：USER / ASSET */
    private String subjectType;

    /** 主体标识 */
    private String subjectKey;

    /** 偏离维度：LOGIN_HOUR / OP_FREQ / LOGIN_IP / TRAFFIC */
    private String dimension;

    /** 异常类型（如：非常规时段操作 / 异常来源登录 / 操作频率异常 / 流量突增） */
    private String anomalyType;

    /** 偏离分数 0-100，越大越异常 */
    private Integer deviationScore;

    /** 实际观测值 */
    private String actualValue;

    /** 基线期望值 */
    private String expectedValue;

    /** 异常明细 JSON */
    private String detailJson;

    /** 状态 0未处理 1已确认 2误报已忽略 */
    private Integer status;

    private LocalDateTime eventTime;

    private LocalDateTime createTime;

    private Integer deleted;
}