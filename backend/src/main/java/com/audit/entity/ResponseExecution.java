package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/**
 * 响应联动执行记录（审计留痕）
 */
@Data
public class ResponseExecution implements Serializable {
    private Long id;

    private Long alertId;

    private Long actionId;

    private String actionName;

    /** AUTO 自动触发 / MANUAL 手动触发 / TEST 连通性测试 */
    private String triggerType;

    private String requestBody;

    private String responseBody;

    /** 0失败 1成功 */
    private Integer status;

    private Integer httpCode;

    private Integer durationMs;

    private String errorMsg;

    private LocalDateTime createTime;

    private Integer deleted;
}