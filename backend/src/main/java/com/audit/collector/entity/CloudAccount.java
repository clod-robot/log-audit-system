package com.audit.collector.entity;

import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 云账号（支持主账号 AK/SK 与跨账号 AssumeRole）
 */
@Data
public class CloudAccount implements Serializable {

    private Long id;

    private String accountName;

    /** ALIYUN / TENCENT / HUAWEI */
    private String provider;

    /** 云厂商主账号 ID（跨账号汇总时用于标识来源账号） */
    private String accountId;

    private String accessKeyId;

    /** AK Secret（AES-GCM 加密存储，写接口加密、用时不回显） */
    private String accessKeySecret;

    /** 跨账号角色 ARN（阿里云 AssumeRole / 腾讯云 CAM 角色 / 华为云 委托） */
    private String roleArn;

    /** STS 临时凭证有效期（秒） */
    private Integer stsDuration;

    /** 区域范围：ALL 或逗号分隔 */
    private String regionScope;

    /** 自定义 Endpoint（私有云/专有云场景） */
    private String endpoint;

    private Integer enabled;

    /** 1=正常 0=异常 */
    private Integer status;

    private String lastError;

    private LocalDateTime lastSyncTime;

    private LocalDateTime createTime;

    private LocalDateTime updateTime;

    private Integer deleted;
}