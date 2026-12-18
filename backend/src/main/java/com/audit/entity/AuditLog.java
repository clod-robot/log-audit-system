package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 审计日志实体（MySQL 落库的结构化元数据，全文存 ES）
 */
@Data
public class AuditLog implements Serializable {
    private Long id;

    /** 全局唯一事件ID */
    private String eventId;

    /** 日志时间 */
    private LocalDateTime logTime;

    /** 日志类型 syslog/snmp_trap/file/agent/database */
    private String logType;

    /** 厂商/品牌 */
    private String vendor;

    /** 产品类型 */
    private String product;

    /** 事件名称 */
    private String eventName;

    /** 事件分类 */
    private String eventCategory;

    /** 源IP */
    private String sourceIp;

    /** 目的IP */
    private String destIp;

    /** 源端口 */
    private Integer sourcePort;

    /** 目的端口 */
    private Integer destPort;

    /** 协议 */
    private String protocol;

    /** 用户名/账号 */
    private String userName;

    /** 主机名 */
    private String hostName;

    /** 威胁等级 1-5 */
    private Integer threatLevel;

    /** 风险分值 0-100 */
    private Integer riskScore;

    /** 原始日志 */
    private String rawMessage;

    /** 命中的规则ID */
    private Long ruleId;

    /** 命中的规则名称 */
    private String ruleName;

    /** 地理信息-国家 */
    private String geoCountry;

    /** 地理信息-城市 */
    private String geoCity;

    /** 扩展字段JSON */
    private String extraJson;

    /** 范式化解析状态 PARSED/PARTIAL/UNRECOGNIZED */
    private String parseStatus;

    /** 命中的解析器名称 */
    private String parserName;

    /** 不可篡改水印 */
    private String watermark;

    /** 重复聚合计数：同一聚合窗口内结构相同日志的累计条数（默认 1） */
    private Integer repeatCount;

    /** 重复日志最近一次出现时间（首条等于 logTime） */
    private LocalDateTime lastTime;

    /**
     * 非落库字段：本条是否为聚合器判定的「重复项」。
     * 为 true 时落库走累加语句（repeat_count += ），否则走幂等插入，
     * 从而与 Kafka 至少一次投递的重复回放区分开，避免重复计数。
     */
    private Boolean aggregateDuplicate;

    /** 归属节点编码（分级分权数据面过滤依据） */
    private String nodeCode;

    private LocalDateTime createTime;

    private Integer deleted;
}