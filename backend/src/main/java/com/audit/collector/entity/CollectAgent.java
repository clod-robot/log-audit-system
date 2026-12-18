package com.audit.collector.entity;

import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * Agent 代理节点（内网主机/数据库/中间件通过 Agent 主动上报）
 */
@Data
public class CollectAgent implements Serializable {

    private Long id;

    /** Agent 唯一标识（客户端生成 UUID） */
    private String agentId;

    private String agentName;

    private String hostIp;

    private String hostName;

    private String os;

    private String version;

    /** 上报令牌 SHA-256 摘要，明文仅在注册响应中返回一次 */
    private String tokenHash;

    /** 1=在线 0=离线 */
    private Integer status;

    private LocalDateTime lastHeartbeat;

    private Long logCount;

    /** Agent 侧采集配置下发（JSON） */
    private String configJson;

    private LocalDateTime createTime;

    private LocalDateTime updateTime;

    private Long deleted;
}