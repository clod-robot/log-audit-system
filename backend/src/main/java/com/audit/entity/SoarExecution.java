package com.audit.entity;

import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/** SOAR 剧本执行实例：一次运行的状态、上下文快照、引擎游标与耗时 */
@Data
public class SoarExecution implements Serializable {

    public static final String STATUS_RUNNING = "RUNNING";
    public static final String STATUS_WAITING = "WAITING";
    public static final String STATUS_WAITING_APPROVAL = "WAITING_APPROVAL";
    public static final String STATUS_SUCCEEDED = "SUCCEEDED";
    public static final String STATUS_FAILED = "FAILED";
    public static final String STATUS_CANCELLED = "CANCELLED";

    private Long id;

    private Long playbookId;

    private String playbookCode;

    private String playbookName;

    private Long alertId;

    /** AUTO / MANUAL / SUBPB */
    private String triggerType;

    /** RUNNING / WAITING / WAITING_APPROVAL / SUCCEEDED / FAILED / CANCELLED */
    private String status;

    /** 1=演练（仅记录不执行） */
    private Integer dryRun;

    private String contextJson;

    private String runtimeJson;

    private String errorMsg;

    /** 触发人；SYSTEM 表示告警自动触发 */
    private String operator;

    private Long parentExecutionId;

    private String parentNodeKey;

    private Integer depth;

    /** WAIT 节点恢复时间 */
    private LocalDateTime resumeAt;

    /** 执行级超时截止时间 */
    private LocalDateTime deadline;

    private LocalDateTime startedAt;

    private LocalDateTime finishedAt;

    private Long durationMs;

    private LocalDateTime createTime;

    private LocalDateTime updateTime;

    private Long deleted;
}
