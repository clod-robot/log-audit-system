package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/** 角色定义：细粒度权限 + 数据范围（分布式/集中式分级分权） */
@Data
public class SysRole implements Serializable {
    private Long id;
    private String roleCode;
    private String roleName;
    private String description;
    /** 权限点编码，逗号分隔；* 表示全部 */
    private String permissions;
    /** 数据范围 ALL/NODE/SELF */
    private String dataScope;
    private Integer builtin;
    private Integer enabled;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
    private Long deleted;
}