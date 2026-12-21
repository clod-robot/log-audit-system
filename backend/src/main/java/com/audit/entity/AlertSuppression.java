package com.audit.entity;

import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 告警抑制规则（误报治理）：按 规则 / 实体（源IP、账号、资产）+ 过期时间 在匹配时直接丢弃告警。
 *
 * <p>所有限定条件为空表示「任意」；为避免一条规则把全部告警静默掉，
 * {@code AlertSuppressionService} 强制要求至少填写一个限定条件（ruleId/ruleCode/sourceIp/userName/assetName）。</p>
 */
@Data
public class AlertSuppression implements Serializable {

    private Long id;

    private String name;

    private Long ruleId;

    private String ruleCode;

    private String sourceIp;

    private String userName;

    private String assetName;

    private String reason;

    /** 过期时间（必填，到期自动失效） */
    private LocalDateTime expireTime;

    /** 1 启用 0 停用 */
    private Integer enabled;

    private String createdBy;

    /** 累计抑制告警数 */
    private Long suppressedCount;

    private LocalDateTime createTime;

    private LocalDateTime updateTime;

    private Long deleted;
}
