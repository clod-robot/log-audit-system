package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/** 合规检查项：AUTO 由系统实时数据自动判定，MANUAL 需人工核查 */
@Data
public class ComplianceCheck implements Serializable {
    private Long id;
    /** DJCP20-S01-001 */
    private String checkCode;
    private String standardCode;
    /** 控制域，如 安全计算环境 / 附录A.5 */
    private String domain;
    /** 控制项名称 */
    private String controlItem;
    /** 标准要求描述 */
    private String requirement;
    /** AUTO / MANUAL */
    private String checkType;
    /** 自动判定表达式标识（由 ComplianceEvaluator 解释） */
    private String checkExpr;
    /** 期望值/判定基线 */
    private String expected;
    /** 权重 1-3 */
    private Integer weight;
    /** 重要程度 高/中/低 */
    private String level;
    private Integer enabled;
    private Integer builtin;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
    private Long deleted;
}