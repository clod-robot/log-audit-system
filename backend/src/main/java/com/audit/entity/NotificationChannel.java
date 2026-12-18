package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 告警通知渠道（站内消息 / 邮件 / 短信 / Webhook）
 */
@Data
public class NotificationChannel implements Serializable {
    private Long id;

    private String channelName;

    /** MESSAGE / EMAIL / SMS / WEBHOOK */
    private String channelType;

    /** 渠道配置 JSON（SMTP / 短信网关 / Webhook 地址等） */
    private String configJson;

    private String remark;

    private Integer enabled;

    private LocalDateTime createTime;

    private LocalDateTime updateTime;

    private Integer deleted;
}