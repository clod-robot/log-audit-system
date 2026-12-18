package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 关联分析事件链实体
 * <p>
 * 多维度（源IP / 账号 / 目的资产）聚合跨设备日志事件，
 * 还原攻击或操作行为的完整链路。
 */
@Data
public class EventChain implements Serializable {
    private Long id;

    /** 链路唯一键（维度+主体+时间桶），用于去重 */
    private String chainKey;

    /** 链路标题 */
    private String chainTitle;

    /** 关联维度：SOURCE_IP / USER_NAME / DEST_IP */
    private String dimension;

    /** 维度主体值（IP 或账号） */
    private String dimKey;

    /** 涉及设备数（跨设备关联的核心指标） */
    private Integer deviceCount;

    /** 事件总数 */
    private Integer eventCount;

    /** 关联到的告警数 */
    private Integer alertCount;

    /** 链路内最高威胁等级 1-5 */
    private Integer maxThreatLevel;

    /** 链路综合风险分 */
    private Integer riskScore;

    private LocalDateTime startTime;

    private LocalDateTime endTime;

    /** 链路明细 JSON：nodes 事件节点（时间序） */
    private String chainJson;

    /** 状态 0开放 1已归档 */
    private Integer status;

    private LocalDateTime createTime;

    private Integer deleted;
}