package com.audit.ueba;

import jakarta.validation.constraints.DecimalMax;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.validation.annotation.Validated;

/**
 * R3 UEBA 与实体风险配置（前缀 audit.ueba）。
 */
@Validated
@Data
@Component
@ConfigurationProperties(prefix = "audit.ueba")
public class UebaProperties {

    /** 总开关：false 时不做实时模型检测、不重算风险快照 */
    private boolean enabled = true;
    /** 风险计算时间窗（小时） */
    @Min(value = 1, message = "audit.ueba.risk-window-hours 必须 >= 1")
    @Max(value = 8760, message = "audit.ueba.risk-window-hours 不能超过 8760")
    private int riskWindowHours = 24;
    /** 时间衰减半衰期（小时） */
    @DecimalMin(value = "0.1", message = "audit.ueba.half-life-hours 必须 >= 0.1")
    @DecimalMax(value = "8760", message = "audit.ueba.half-life-hours 不能超过 8760")
    private double halfLifeHours = 24;
    /** 风险传播开关（用户 → 主机 → 资源 IP，一跳） */
    private boolean propagationEnabled = true;
    /** 传播系数：目标得分 += 源得分 × factor */
    @DecimalMin(value = "0.0", message = "audit.ueba.propagation-factor 必须在 0~1 之间")
    @DecimalMax(value = "1.0", message = "audit.ueba.propagation-factor 必须在 0~1 之间")
    private double propagationFactor = 0.5;
    /** 源实体得分低于该值不向外传播 */
    @DecimalMin(value = "0.0", message = "audit.ueba.propagation-min-source-score 不能为负数")
    @DecimalMax(value = "1000.0", message = "audit.ueba.propagation-min-source-score 不能超过 1000")
    private double propagationMinSourceScore = 25;
    /** 单个目标实体由传播获得的上限分 */
    @DecimalMin(value = "0.0", message = "audit.ueba.propagation-max-score 不能为负数")
    @DecimalMax(value = "1000.0", message = "audit.ueba.propagation-max-score 不能超过 1000")
    private double propagationMaxScore = 40;
    /** 每个源实体最多传播给多少个目标 */
    @Min(value = 1, message = "audit.ueba.propagation-max-targets 必须 >= 1")
    @Max(value = 1000, message = "audit.ueba.propagation-max-targets 不能超过 1000")
    private int propagationMaxTargets = 10;
    /** 单类信号单次重算最多读取条数 */
    @Min(value = 1, message = "audit.ueba.risk-max-signals 必须 >= 1")
    @Max(value = 10000000, message = "audit.ueba.risk-max-signals 不能超过 10000000")
    private int riskMaxSignals = 20000;
    /** 行为模型训练窗口（天） */
    @Min(value = 1, message = "audit.ueba.train-lookback-days 必须 >= 1")
    @Max(value = 3650, message = "audit.ueba.train-lookback-days 不能超过 3650")
    private int trainLookbackDays = 14;
    /** 冷启动最少样本量：模型样本不足则为 COLD_START，不产出信号 */
    @Min(value = 1, message = "audit.ueba.cold-start-min-samples 必须 >= 1")
    @Max(value = 1000000, message = "audit.ueba.cold-start-min-samples 不能超过 1000000")
    private int coldStartMinSamples = 20;
    /** 是否启用定时训练 */
    private boolean trainEnabled = true;
    /** 训练 cron（仅 web 进程） */
    @NotBlank(message = "audit.ueba.train-cron 不能为空")
    private String trainCron = "0 20 2 * * ?";
    /** 风险快照重算间隔（秒） */
    @Min(value = 1, message = "audit.ueba.risk-refresh-seconds 必须 >= 1")
    @Max(value = 86400, message = "audit.ueba.risk-refresh-seconds 不能超过 86400")
    private long riskRefreshSeconds = 300;
}
