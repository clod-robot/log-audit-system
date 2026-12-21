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

    /** WAIT 节点最大等待秒 */
    private int waitMaxSeconds = 3600;

    /** 定时恢复扫描间隔毫秒 */
    private long reaperIntervalMs = 5000;
}
