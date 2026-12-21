package com.audit.query;

import com.audit.security.DataScopeHelper;

/**
 * 安全事件查询条件（null 字段不参与过滤）。
 */
public class IncidentQuery {

    public Long id;
    public String keyword;
    public String status;
    public Integer severity;
    public String assignee;
    public String attackTactic;
    /** 统计时间窗起点（create_time >= from，可空） */
    public java.time.LocalDateTime from;
    public DataScopeHelper.Scope scope;
    public long offset;
    public long limit = 20;
}
