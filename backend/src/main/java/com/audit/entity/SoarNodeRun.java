package com.audit.entity;

import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/** SOAR 节点执行记录（执行轨迹中的一行） */
@Data
public class SoarNodeRun implements Serializable {

    public static final String STATUS_RUNNING = "RUNNING";
    public static final String STATUS_WAITING = "WAITING";
    public static final String STATUS_WAITING_APPROVAL = "WAITING_APPROVAL";
    public static final String STATUS_SUCCEEDED = "SUCCEEDED";
    public static final String STATUS_FAILED = "FAILED";
    public static final String STATUS_SKIPPED = "SKIPPED";
    public static final String STATUS_REJECTED = "REJECTED";
    public static final String STATUS_TIMED_OUT = "TIMED_OUT";
    public static final String STATUS_CANCELLED = "CANCELLED";

    private Long id;

    private Long executionId;

    private String nodeKey;

    /** CONDITION / ACTION / APPROVAL / WAIT / PARALLEL / SUBPLAYBOOK / COMPENSATE */
    private String nodeType;

    private String nodeName;

    private String status;

    private Integer attempt;

    private String inputJson;

    private String outputJson;

    private String errorMsg;

    private LocalDateTime resumeAt;

    private LocalDateTime startedAt;

    private LocalDateTime finishedAt;

    private Integer durationMs;

    private LocalDateTime createTime;

    private LocalDateTime updateTime;

    private Long deleted;
}
