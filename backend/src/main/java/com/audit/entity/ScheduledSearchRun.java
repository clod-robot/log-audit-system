package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/** R5 定时检索执行留痕（append-only）。 */
@Data
public class ScheduledSearchRun implements Serializable {
    private Long id;
    private Long scheduledId;
    private Long savedId;
    private LocalDateTime startedAt;
    private LocalDateTime finishedAt;
    private Integer hitCount;
    private String status;
    private String errorMsg;
    private Long alertId;
}
