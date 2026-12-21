package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 响应联动动作：防火墙 / EDR / 任意 Webhook 的 HTTP API 调用配置
 */
@Data
public class ResponseAction implements Serializable {
    private Long id;

    private String actionName;

    /** FIREWALL / EDR / WEBHOOK / OTHER */
    private String targetType;

    /** 目标 API 地址（http/https） */
    private String url;

    /** POST / PUT */
    private String method;

    /** 自定义请求头 JSON */
    private String headersJson;

    /** 请求体模板，支持 ${sourceIp} 等变量 */
    private String bodyTemplate;

    /** Bearer Token / API Key */
    private String authToken;

    private Integer timeoutMs;

    /** R4 动作目录类型：WEBHOOK / BLOCK_IP / DISABLE_ACCOUNT / ISOLATE_HOST / NOTIFY / CREATE_TICKET */
    private String actionType;

    /** R4 风险级别：LOW / MEDIUM / HIGH（HIGH 执行前必须人工审批；危险类动作类型最低为 HIGH） */
    private String riskLevel;

    /** R4 动作参数 JSON（如通知接收人、封禁时长 op 等），键值覆盖/补充上下文变量 */
    private String paramsJson;

    private Integer enabled;

    private String remark;

    private LocalDateTime createTime;

    private LocalDateTime updateTime;

    private Integer deleted;
}