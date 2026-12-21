package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * IOC 命中记录实体（取证留痕，只增不改）。
 *
 * <p>无论是否提权告警都留痕：dedup=1 表示命中但被去重窗口抑制，
 * 便于事后审计“为什么这条没告警”。</p>
 */
@Data
public class IocHit implements Serializable {
    private Long id;

    /** 命中的 IOC id */
    private Long iocId;

    /** IOC 类型 */
    private String iocType;

    /** 命中的 IOC 值 */
    private String iocValue;

    /** 关联日志 eventId */
    private String eventId;

    /** 日志来源 IP */
    private String sourceIp;

    /** 日志目的 IP */
    private String destIp;

    /** 账号 */
    private String userName;

    /** 主机 */
    private String hostName;

    /** 命中字段：sourceIp/destIp/userName/hostName/url */
    private String hitField;

    /** 命中时风险分 */
    private Integer riskScore;

    /** 提权生成的告警 id（去重时为 null） */
    private Long alertId;

    /** 1 表示命中但被去重窗口抑制 */
    private Integer dedup;

    /** 日志事件时间 */
    private LocalDateTime eventTime;

    private LocalDateTime createTime;

    private Long deleted;
}
