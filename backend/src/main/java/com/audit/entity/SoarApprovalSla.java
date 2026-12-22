package com.audit.entity;

import lombok.Data;
import java.io.Serializable;
import java.time.LocalDateTime;

/** R5/G8 审批 SLA 留痕：提醒与升级各只执行一次（幂等）。 */
@Data
public class SoarApprovalSla implements Serializable {
    private Long id;
    private Long approvalId;
    private LocalDateTime remindedAt;
    private LocalDateTime escalatedAt;
    private String escalatedTo;
    private String status;
    private LocalDateTime createTime;
    private LocalDateTime updateTime;
    private Integer deleted;
}
