package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/** 分布式部署节点：集中式管理端的节点注册与心跳 */
@Data
public class ClusterNode implements Serializable {
    private Long id;
    private String nodeCode;
    private String nodeName;
    /** CENTRAL中心管理节点/COLLECTOR采集节点/STORAGE存储节点/ANALYSIS分析节点 */
    private String nodeType;
    private String hostIp;
    private String zone;
    private String endpoint;
    private Integer status;
    private LocalDateTime heartbeatTime;
    private Long logCount;
    private Integer cpuUsage;
    private Integer memoryUsage;
    private String version;
    private String remark;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
    private Long deleted;
}