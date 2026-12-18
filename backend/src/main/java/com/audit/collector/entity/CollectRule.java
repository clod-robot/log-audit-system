package com.audit.collector.entity;

import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 采集规则：云账号 + 云产品 + 资源匹配范围，驱动自动发现与自动建源
 */
@Data
public class CollectRule implements Serializable {

    private Long id;

    private String ruleName;

    private Long cloudAccountId;

    /** 云厂商：ALIYUN/TENCENT/HUAWEI */
    private String provider;

    /** 云产品编码，见 CloudProductCatalog，如 SLS/RDS/CLB */
    private String productCode;

    /** ALL / INSTANCE_FILTER / ATTRIBUTE_FILTER */
    private String scopeType;

    /** INSTANCE_FILTER：逗号分隔的实例ID */
    private String instanceIds;

    /** ATTRIBUTE_FILTER：JSON 属性条件，如 {"region":"cn-hangzhou","engine":"MySQL","nameRegex":"prod-.*"} */
    private String attributeFilter;

    /** 区域范围：ALL 或逗号分隔区域列表 */
    private String regionScope;

    /** 发现到资源后自动创建数据源 */
    private Integer autoCreate;

    /** 自动创建的数据源协议 */
    private String protocol;

    /** 发现轮询间隔（秒） */
    private Integer intervalSec;

    private Integer enabled;

    private LocalDateTime lastRunTime;

    private Integer discoveredCount;

    private String lastResult;

    private LocalDateTime createTime;

    private LocalDateTime updateTime;

    private Integer deleted;
}