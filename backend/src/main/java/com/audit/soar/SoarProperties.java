package com.audit.soar;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/** R4 SOAR 配置（audit.soar.*），与 application.yml / .env.example 同步 */
@Data
@Component
@ConfigurationProperties(prefix = "audit.soar")
public class SoarProperties {

    /** 总开关：false 时告警不再自动触发剧本（手动运行仍可用） */
    private boolean enabled = true;

    /** 子流程最大嵌套深度 */
    private int maxDepth = 3;

    /** 单个 PARALLEL 节点的分支并发线程数（全局上限） */
    private int parallelThreads = 4;

    /** 审批默认超时秒（节点未配置 timeoutSeconds 时） */
    private int approvalTimeoutSeconds = 86400;

    /**
     * 高危动作（BLOCK_IP/DISABLE_ACCOUNT/ISOLATE_HOST 或 riskLevel=HIGH）所需审批人数：
     * 1=单人审批（默认）；2=双人复核（两名不同审批人通过后才执行，V3）。
     */
    private int highRiskRequiredApprovals = 1;

    /** WAIT 节点最大等待秒 */
    private int waitMaxSeconds = 3600;

    /** 定时恢复扫描间隔毫秒 */
    private long reaperIntervalMs = 5000;

    /** 执行记录保留天数：终态执行超过该天数由清理任务逻辑删除（<=0 关闭自动清理） */
    private int retentionDays = 180;

    /** 清理任务扫描间隔毫秒 */
    private long cleanupIntervalMs = 3600000;

    /** 单批清理条数（1-2000） */
    private int cleanupBatchSize = 500;

    // ===== G8 审批 SLA 提醒与升级 =====
    private boolean approvalSlaEnabled = true;
    /** 到期前多少分钟提醒（0 关闭提醒） */
    private int approvalSlaReminderMinutes = 30;
    /** 超时后多少分钟自动升级（0 关闭升级，仅提醒） */
    private int approvalSlaEscalationMinutes = 0;
    /** 升级接收人（逗号分隔的用户名；为空则仅站内通知发起人） */
    private String approvalSlaEscalateTo = "";
    /** SLA 扫描间隔毫秒 */
    private long approvalSlaPollMs = 60000;
}
