package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 预置安全场景实体（5 大类 50+ 场景，开箱即用）
 */
@Data
public class SecurityScenario implements Serializable {
    private Long id;

    /** 场景编码 SC-XXXX-XX */
    private String scenarioCode;

    /** 场景名称 */
    private String scenarioName;

    /** 场景大类：非法访问/可疑入侵/病毒爆发/设备异常/弱点攻击 */
    private String category;

    /** 场景说明 */
    private String description;

    /** 典型攻击链路描述 */
    private String attackChain;

    /** 映射的规则编码（逗号分隔，关联 security_rule.rule_code） */
    private String ruleCodes;

    /** 是否启用 */
    private Integer enabled;

    /** 是否内置 1是 0否 */
    private Integer builtin;

    private LocalDateTime createTime;

    private LocalDateTime updateTime;

    private Long deleted;
}