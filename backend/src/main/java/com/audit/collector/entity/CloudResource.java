package com.audit.collector.entity;

import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 云资源实例（自动发现结果，作为采集编排的输入）
 */
@Data
public class CloudResource implements Serializable {

    private Long id;

    private Long cloudAccountId;

    private String provider;

    private String region;

    /** storage / network / database / security / compute / middleware */
    private String resourceCategory;

    /** 云产品编码：OSS/SLS/CLB/VPC/RDS/PolarDB/WAF... */
    private String productCode;

    private String instanceId;

    private String instanceName;

    /** 实例属性（JSON）：标签、引擎版本、规格、可用区等，用于属性过滤 */
    private String attributesJson;

    /** 0=已发现未采集 1=已建源采集中 2=被规则排除 */
    private Integer collectStatus;

    private Long datasourceId;

    private LocalDateTime lastSeen;

    private LocalDateTime createTime;

    private LocalDateTime updateTime;

    private Long deleted;
}