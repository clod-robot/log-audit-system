package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDate;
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
    /** BUG-01：告警去重日期（唯一键 scheduled_id + alert_date 保证同日最多一条告警） */
    private LocalDate alertDate;
}
