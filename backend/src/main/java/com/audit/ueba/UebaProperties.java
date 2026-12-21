package com.audit.ueba;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * R3 UEBA 与实体风险配置（前缀 audit.ueba）。
 */
@Data
@Component
@ConfigurationProperties(prefix = "audit.ueba")
public class UebaProperties {

    /** 总开关：false 时不做实时模型检测、不重算风险快照 */
    private boolean enabled = true;
    /** 风险计算时间窗（小时） */
    private int riskWindowHours = 24;
    /** 时间衰减半衰期（小时） */
    private double halfLifeHours = 24;
    /** 风险传播开关（用户 → 主机 → 资源 IP，一跳） */
    private boolean propagationEnabled = true;
    /** 传播系数：目标得分 += 源得分 × factor */
    private double propagationFactor = 0.5;
    /** 源实体得分低于该值不向外传播 */
    private double propagationMinSourceScore = 25;
    /** 单个目标实体由传播获得的上限分 */
    private double propagationMaxScore = 40;
    /** 每个源实体最多传播给多少个目标 */
    private int propagationMaxTargets = 10;
    /** 单类信号单次重算最多读取条数 */
    private int riskMaxSignals = 20000;
    /** 行为模型训练窗口（天） */
    private int trainLookbackDays = 14;
    /** 冷启动最少样本量：模型样本不足则为 COLD_START，不产出信号 */
    private int coldStartMinSamples = 20;
    /** 是否启用定时训练 */
    private boolean trainEnabled = true;
    /** 训练 cron（仅 web 进程） */
    private String trainCron = "0 20 2 * * ?";
    /** 风险快照重算间隔（秒） */
    private long riskRefreshSeconds = 300;
}
