package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 威胁情报 IOC 指标实体。
 *
 * <p>ioc_value 入库前统一归一化（小写、去协议/路径），配合 ioc_type 建唯一键，
 * 保证同一指标重复导入幂等。命中匹配走 IocMatcher 策略（精确 + 域名后缀）。</p>
 */
@Data
public class ThreatIoc implements Serializable {
    private Long id;

    /** 指标类型：ip/domain/url/hash/md5/sha256 */
    private String iocType;

    /** 指标值（归一化后） */
    private String iocValue;

    /** 置信度 0-100，命中阈值按此过滤 */
    private Integer confidence;

    /** 严重程度 1-5 */
    private Integer severity;

    /** 来源标识：abuse.ch/urlhaus / manual / otx / cisa_kev */
    private String source;

    /** ATT&CK 战术（如 Command-and-Control） */
    private String attackTactic;

    /** 标签，逗号分隔 */
    private String tags;

    /** 过期时间，NULL 表示永不过期 */
    private LocalDateTime expireTime;

    /** 描述 */
    private String description;

    /** 是否启用 1是 0否 */
    private Integer enabled;

    /** 命中次数 */
    private Long hitCount;

    /** 最近命中时间 */
    private LocalDateTime lastHitTime;

    private LocalDateTime createTime;

    private LocalDateTime updateTime;

    /** 逻辑删除令牌（0 存活） */
    private Long deleted;
}
