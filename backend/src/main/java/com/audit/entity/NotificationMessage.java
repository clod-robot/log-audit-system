package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 站内消息中心消息
 */
@Data
public class NotificationMessage implements Serializable {
    private Long id;

    private String title;

    private String content;

    private Integer level;

    private String alertType;

    private String sourceIp;

    private String userName;

    private Long alertId;

    /** 渠道类型：MESSAGE / EMAIL / SMS / WEBHOOK（失败降级也留痕） */
    private String channelType;

    private String recipient;

    /** 状态 0未读 1已读 */
    private Integer status;

    private LocalDateTime createTime;

    private Integer deleted;
}