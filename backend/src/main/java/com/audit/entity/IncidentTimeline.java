package com.audit.entity;

import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 事件时间线条目（不可变留痕）：告警归并、状态流转、责任人变更、备注。
 */
@Data
public class IncidentTimeline implements Serializable {

    public static final String TYPE_ALERT = "ALERT";
    public static final String TYPE_NOTE = "NOTE";
    public static final String TYPE_STATUS = "STATUS";
    public static final String TYPE_ASSIGN = "ASSIGN";

    private Long id;

    private Long incidentId;

    /** ALERT / NOTE / STATUS / ASSIGN */
    private String itemType;

    /** 关联对象ID（如告警ID） */
    private Long refId;

    private String content;

    /** 操作人，system 表示系统自动 */
    private String operator;

    private LocalDateTime createTime;
}
