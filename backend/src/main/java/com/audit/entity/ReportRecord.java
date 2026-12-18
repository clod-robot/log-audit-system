package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/** 报表生成记录（用于回溯与报表历史） */
@Data
public class ReportRecord implements Serializable {
    private Long id;
    private String templateCode;
    private String templateName;
    private String period;
    private LocalDateTime rangeStart;
    private LocalDateTime rangeEnd;
    private String format;
    private Long rowCount;
    private Integer score;
    private String createdBy;
    private LocalDateTime createTime;
    private Integer deleted;
}