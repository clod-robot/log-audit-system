package com.audit.collector.entity;

import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 采集数据源：一条记录对应一个可采集的数据源实例
 * （一台设备、一个数据库、一个文件目录、一个 Kafka Topic、一台 Agent 主机或一个云产品日志库）
 */
@Data
public class CollectDatasource implements Serializable {

    private Long id;

    private String sourceName;

    /** 采集协议，见 CollectProtocol */
    private String protocol;

    /** 资产类型：网络设备/安全设备/主机/数据库/中间件/业务系统/云产品 */
    private String assetCategory;

    private String vendor;
    private String product;
    private String model;
    private String host;
    private Integer port;

    /** 协议参数（JSON）：如 JDBC 的 url/query、FTP 的 remoteDir、Kafka 的 topic */
    private String configJson;

    /** 被动接收通道的接入令牌哈希（HTTP/Agent 场景） */
    private String accessTokenHash;

    /** 关联云账号（云产品数据源） */
    private Long cloudAccountId;

    /** 云资源实例ID（自动发现创建时写入） */
    private String resourceId;

    private Integer enabled;

    /** 1=正常 0=异常 */
    private Integer healthStatus;

    private String lastError;

    private LocalDateTime lastHeartbeat;

    private Long collectedCount;

    private Long errorCount;

    private String remark;

    private LocalDateTime createTime;

    private LocalDateTime updateTime;

    private Integer deleted;
}