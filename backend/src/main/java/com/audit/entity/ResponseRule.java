package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 响应联动策略：告警等级/类型 -> 动作集合
 */
@Data
public class ResponseRule implements Serializable {
    private Long id;

    private String ruleName;

    /** 最低威胁等级 1-5 */
    private Integer minLevel;

    /** 事件类型，空=全部 */
    private String alertType;

    /** 动作ID列表，逗号分隔 */
    private String actionIds;

    /** 是否自动执行 1是 0否（关闭时仅可手动触发） */
    private Integer autoExecute;

    /** 执行延迟（秒），用于观察/确认窗口 */
    private Integer delaySeconds;

    private Integer enabled;

    private String remark;

    private LocalDateTime createTime;

    private LocalDateTime updateTime;

    private Integer deleted;
}