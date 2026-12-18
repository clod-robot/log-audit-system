package com.audit.entity;

import lombok.Data;

import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 操作日志（三权分立监督数据：记录全部写操作，谁在何时从哪个 IP 做了什么、结果如何）。
 *
 * <p>等保 2.0 三权分立要求审计管理员可监督系统管理员与安全管理员的全部操作。
 * 本表<b>不设 deleted 列、不提供任何删除/修改接口</b>——审计记录必须不可篡改；
 * 由 OperationLogAspect 异步写入，避免拖慢业务请求。</p>
 */
@Data
public class OperationLog implements Serializable {

    private Long id;

    /** 操作人（未认证时为 anonymous） */
    private String username;

    /** 操作时携带的角色（多个取首个） */
    private String role;

    /** HTTP 方法 POST/PUT/DELETE */
    private String httpMethod;

    /** 请求路径（含 query） */
    private String uri;

    /** 请求参数（脱敏后 JSON） */
    private String params;

    /** 业务响应码（Result.code） */
    private Integer resultCode;

    /** HTTP 状态码 */
    private Integer httpStatus;

    /** 来源 IP */
    private String clientIp;

    /** 耗时毫秒 */
    private Integer costMs;

    /** 是否成功（业务码 200） */
    private Integer success;

    private LocalDateTime createTime;
}
