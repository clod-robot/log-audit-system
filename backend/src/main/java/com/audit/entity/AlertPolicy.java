package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 告警通知策略：按事件等级 + 事件类型 + 渠道分发
 */
@Data
public class AlertPolicy implements Serializable {
    private Long id;

    private String policyName;

    /** 最低威胁等级（>= 该等级触发）1-5 */
    private Integer minLevel;

    /** 事件类型，空表示全部；多个用逗号分隔 */
    private String alertType;

    /** 使用的渠道类型，空表示全部启用渠道；多个用逗号分隔 */
    private String channelTypes;

    /** 接收人（邮箱/手机号/角色），逗号分隔 */
    private String recipients;

    private Integer enabled;

    private String remark;

    private LocalDateTime createTime;

    private LocalDateTime updateTime;

    private Integer deleted;
}