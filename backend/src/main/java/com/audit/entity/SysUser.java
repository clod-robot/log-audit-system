package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 系统用户
 */
@Data
public class SysUser implements Serializable {
    private Long id;

    private String username;

    private String password;

    private String realName;

    private String email;

    private String phone;

    /** 角色 ADMIN/AUDITOR/OPERATOR（与 sys_role 关联的主角色，兼容 JWT） */
    private String role;

    /** 所属节点编码（分布式部署） */
    private String nodeCode;

    /** 数据范围覆盖 ALL/NODE/SELF，空=跟随角色 */
    private String dataScopeOverride;

    /** 状态 1启用 0禁用 */
    private Integer status;

    private LocalDateTime lastLoginTime;

    private LocalDateTime createTime;

    private Long deleted;
}