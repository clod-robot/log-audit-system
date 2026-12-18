package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/** 节点心跳历史（集中监控与离线判定） */
@Data
public class ClusterHeartbeat implements Serializable {
    private Long id;
    private String nodeCode;
    private Integer cpuUsage;
    private Integer memoryUsage;
    private Long logCount;
    private Integer status;
    private String detail;
    private LocalDateTime createTime;
}