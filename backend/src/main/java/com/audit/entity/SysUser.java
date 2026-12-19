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

    /** MFA 双因素认证是否启用 1启用 0/空未启用（等保三级身份鉴别） */
    private Integer mfaEnabled;

    /** TOTP 密钥（Base32），仅后端持有，绝不下发前端 */
    private String mfaSecret;

    /** 一次性恢复码摘要集合（JSON 数组，SHA-256），用后即销 */
    private String mfaRecoveryHash;

    /** 最近一次设置/修改密码时间（用于定期更换判定） */
    private LocalDateTime passwordUpdateTime;

    /** 下次登录必须修改密码：1 是 0 否（新建用户/管理员重置/首次登录强制改密） */
    private Integer passwordMustChange;

    private LocalDateTime lastLoginTime;

    private LocalDateTime createTime;

    private Long deleted;
}