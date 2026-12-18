package com.audit.query;

import com.audit.security.DataScopeHelper;

import java.time.LocalDateTime;

/**
 * 告警检索条件（供 mapper.xml 动态 SQL 使用）。字段为 null 时不参与过滤。
 */
public class AlertEventQuery {

    public Long id;
    public String keyword;
    public Integer threatLevel;
    public Integer status;
    public String alertType;
    public String sourceIp;
    public String userName;
    public LocalDateTime from;
    public DataScopeHelper.Scope scope;
    public long offset;
    public long limit = 20;
}
