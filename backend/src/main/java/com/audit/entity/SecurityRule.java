package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 关联分析规则实体（内置规则 ≥200 条 + 自定义规则）
 */
@Data
public class SecurityRule implements Serializable {
    private Long id;

    /** 规则编码 */
    private String ruleCode;

    /** 规则名称 */
    private String ruleName;

    /** 规则分类：暴力破解/C&C通信/账号异常/权限提升/数据外泄/合规/自定义 */
    private String ruleCategory;

    /** ATT&CK 战术编码（如 Credential-Access） */
    private String attackTactic;

    /** ATT&CK 技术编号（如 T1110） */
    private String attackTechnique;

    /** ATT&CK 战术中文名 */
    private String attackTacticName;

    /** 规则类型：simple单条 / correlation关联 / threshold阈值 / aggregate聚合 */
    private String ruleType;

    /** 威胁等级 1-5 */
    private Integer threatLevel;

    /** 风险分值 */
    private Integer riskScore;

    /** 规则逻辑(JSON条件表达式) */
    private String conditionExpr;

    /** 时间窗口（秒），用于关联/阈值规则 */
    private Integer timeWindow;

    /** 触发阈值 */
    private Integer threshold;

    /** 规则描述 */
    private String description;

    /** 是否内置 1是 0否 */
    private Integer builtin;

    /** 是否启用 1是 0否 */
    private Integer enabled;

    /** 命中次数 */
    private Long hitCount;

    private LocalDateTime lastHitTime;

    private LocalDateTime createTime;

    private LocalDateTime updateTime;

    private Long deleted;
}