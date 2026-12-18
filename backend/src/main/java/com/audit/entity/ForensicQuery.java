package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 溯源检索历史
 */
@Data
public class ForensicQuery implements Serializable {
    private Long id;

    private String queryName;

    /** 检索条件 JSON */
    private String queryJson;

    /** 命中条数与检索耗时 */
    private Long resultCount;

    private Long elapsedMs;

    private String createdBy;

    private LocalDateTime createTime;

    private Integer deleted;
}