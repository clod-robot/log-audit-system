package com.audit.soar;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.validation.annotation.Validated;

/** R4 SOAR 配置（audit.soar.*），与 application.yml / .env.example 同步 */
@Validated
@Data
@Component
@ConfigurationProperties(prefix = "audit.soar")
public class SoarProperties {

    /** 总开关：false 时告警不再自动触发剧本（手动运行仍可用） */
    private boolean enabled = true;

    /** 子流程最大嵌套深度 */
    @Min(value = 1, message = "audit.soar.max-depth 必须 >= 1")
    @Max(value = 10, message = "audit.soar.max-depth 不能超过 10")
    private int maxDepth = 3;

    /** 单个 PARALLEL 节点的分支并发线程数（全局上限） */
    @Min(value = 1, message = "audit.soar.parallel-threads 必须 >= 1")
    @Max(value = 64, message = "audit.soar.parallel-threads 不能超过 64")
    private int parallelThreads = 4;

    /** 审批默认超时秒（节点未配置 timeoutSeconds 时） */
    @Min(value = 1, message = "audit.soar.approval-timeout-seconds 必须 >= 1")
    @Max(value = 2592000, message = "audit.soar.approval-timeout-seconds 不能超过 2592000")
    private int approvalTimeoutSeconds = 86400;

    /**
     * 高危动作（BLOCK_IP/DISABLE_ACCOUNT/ISOLATE_HOST 或 riskLevel=HIGH）所需审批人数：
     * 1=单人审批（默认）；2=双人复核（两名不同审批人通过后才执行，V3）。
     */
    @Min(value = 1, message = "audit.soar.high-risk-required-approvals 必须为 1 或 2")
    @Max(value = 2, message = "audit.soar.high-risk-required-approvals 必须为 1 或 2")
    private int highRiskRequiredApprovals = 1;

    /** WAIT 节点最大等待秒 */
    @Min(value = 1, message = "audit.soar.wait-max-seconds 必须 >= 1")
    @Max(value = 2592000, message = "audit.soar.wait-max-seconds 不能超过 2592000")
    private int waitMaxSeconds = 3600;

    /** 定时恢复扫描间隔毫秒 */
    @Min(value = 100, message = "audit.soar.reaper-interval-ms 必须 >= 100")
    @Max(value = 3600000, message = "audit.soar.reaper-interval-ms 不能超过 3600000")
    private long reaperIntervalMs = 5000;

    /** 执行记录保留天数：终态执行超过该天数由清理任务逻辑删除（<=0 关闭自动清理） */
    private int retentionDays = 180;

    /** 清理任务扫描间隔毫秒 */
    @Min(value = 1000, message = "audit.soar.cleanup-interval-ms 必须 >= 1000")
    @Max(value = 86400000, message = "audit.soar.cleanup-interval-ms 不能超过 86400000")
    private long cleanupIntervalMs = 3600000;

    /** 单批清理条数（1-2000） */
    @Min(value = 1, message = "audit.soar.cleanup-batch-size 必须在 1~2000 之间")
    @Max(value = 2000, message = "audit.soar.cleanup-batch-size 必须在 1~2000 之间")
    private int cleanupBatchSize = 500;

    // ===== G8 审批 SLA 提醒与升级 =====
    private boolean approvalSlaEnabled = true;
    /** 到期前多少分钟提醒（0 关闭提醒） */
    @Min(value = 0, message = "audit.soar.approval-sla-reminder-minutes 不能为负数")
    @Max(value = 43200, message = "audit.soar.approval-sla-reminder-minutes 不能超过 43200")
    private int approvalSlaReminderMinutes = 30;
    /** 超时后多少分钟自动升级（0 关闭升级，仅提醒） */
    @Min(value = 0, message = "audit.soar.approval-sla-escalation-minutes 不能为负数")
    @Max(value = 43200, message = "audit.soar.approval-sla-escalation-minutes 不能超过 43200")
    private int approvalSlaEscalationMinutes = 0;
    /** 升级接收人（逗号分隔的用户名；为空则仅站内通知发起人） */
    private String approvalSlaEscalateTo = "";
    /** SLA 扫描间隔毫秒 */
    @Min(value = 1000, message = "audit.soar.approval-sla-poll-ms 必须 >= 1000")
    @Max(value = 3600000, message = "audit.soar.approval-sla-poll-ms 不能超过 3600000")
    private long approvalSlaPollMs = 60000;
}
