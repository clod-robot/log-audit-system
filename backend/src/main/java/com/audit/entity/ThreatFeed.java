package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 威胁情报源配置实体。
 *
 * <p>默认 enabled=0，原因有二：其一，生产环境有出站白名单，启用前必须放通对应域名；
 * 其二，拉取必须走 SsrfSafeHttpClient 做 URL/IP 校验，防止 SSRF/DNS rebinding。</p>
 */
@Data
public class ThreatFeed implements Serializable {
    private Long id;

    /** 情报源编码：URLHAUS/FEODO/SSLBL/CISA_KEV/OTX/ABUSEIPDB/CUSTOM */
    private String feedCode;

    /** 情报源名称 */
    private String feedName;

    /** 拉取地址 */
    private String feedUrl;

    /** 数据格式：csv/json/text/stix */
    private String feedFormat;

    /** 产出 IOC 类型：ip/domain/url/hash */
    private String iocType;

    /** 鉴权头（加密存储，仅需 key 的源使用），如 "X-OTX-API-KEY: xxx" */
    private String authHeader;

    /** 是否启用，默认 0 */
    private Integer enabled;

    /** 拉取间隔分钟 */
    private Integer pullIntervalMin;

    /** 最近拉取时间 */
    private LocalDateTime lastPullTime;

    /** 最近拉取状态：OK/FAILED/SKIPPED */
    private String lastStatus;

    /** 最近拉取条数 */
    private Integer lastCount;

    /** 说明 */
    private String description;

    private LocalDateTime createTime;

    private LocalDateTime updateTime;

    private Long deleted;
}
