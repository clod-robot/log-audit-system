package com.audit.entity;

import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 系统配置（Web 管理端可视化设置持久化）
 *
 * <p>DB 中保存的值为「覆盖值」：有则优先生效，无则回落到 application.yml / 环境变量。
 * 修改不会直接改写 yml，需重启的配置会在保存时明确返回给前端提示。</p>
 */
@Data
public class SysConfig implements Serializable {

    private Long id;

    /** 配置键（全局唯一） */
    private String configKey;

    /** 配置值（字符串存储，按类型在前端渲染） */
    private String configValue;

    /** 分组：general / network / ntp */
    private String category;

    /** 说明 */
    private String description;

    private LocalDateTime updateTime;

    /** 修改人 */
    private String updateBy;
}