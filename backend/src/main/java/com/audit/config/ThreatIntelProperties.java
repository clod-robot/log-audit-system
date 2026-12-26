package com.audit.config;

import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;
import org.springframework.validation.annotation.Validated;

import java.util.ArrayList;
import java.util.List;

/**
 * 威胁情报配置（对应 application.yml 的 audit.threat-intel 节点）。
 *
 * <p>默认关闭匹配与自动拉取：生产环境需先确认出站白名单放通情报源域名，并配置好
 * 情报源鉴权后，再显式打开 enabled。这是 fail-closed 原则的延续。</p>
 */
@Validated
@Data
@Component
@ConfigurationProperties(prefix = "audit.threat-intel")
public class ThreatIntelProperties {

    /** 威胁情报匹配总开关 */
    private boolean enabled = false;

    /** 命中提权的最低置信度（低于此值只留痕不告警） */
    @Min(value = 0, message = "audit.threat-intel.min-confidence 必须在 0~100 之间")
    @Max(value = 100, message = "audit.threat-intel.min-confidence 必须在 0~100 之间")
    private int minConfidence = 70;

    /** 命中提权告警的最低风险分 */
    @Min(value = 0, message = "audit.threat-intel.min-risk-score 必须在 0~100 之间")
    @Max(value = 100, message = "audit.threat-intel.min-risk-score 必须在 0~100 之间")
    private int minRiskScore = 60;

    /** 同一 IOC + 事件 去重窗口（秒） */
    @Min(value = 0, message = "audit.threat-intel.dedup-window-seconds 不能为负数")
    @Max(value = 86400, message = "audit.threat-intel.dedup-window-seconds 不能超过 86400")
    private int dedupWindowSeconds = 300;

    /** 缓存刷新间隔（秒） */
    @Min(value = 1, message = "audit.threat-intel.cache-refresh-seconds 必须 >= 1")
    @Max(value = 86400, message = "audit.threat-intel.cache-refresh-seconds 不能超过 86400")
    private int cacheRefreshSeconds = 60;

    /** 自动拉取开关（默认关，需放通出站白名单） */
    private boolean feedPullEnabled = false;

    /** 单次拉取超时毫秒 */
    @Min(value = 100, message = "audit.threat-intel.pull-timeout-ms 必须 >= 100")
    @Max(value = 600000, message = "audit.threat-intel.pull-timeout-ms 不能超过 600000")
    private int pullTimeoutMs = 30000;

    /** PERF-05：单次拉取/导入最多处理的 IOC 数（超限截断并标记 truncated） */
    @Min(value = 1, message = "audit.threat-intel.max-iocs-per-pull 必须 >= 1")
    @Max(value = 10000000, message = "audit.threat-intel.max-iocs-per-pull 不能超过 10000000")
    private int maxIocsPerPull = 50000;

    /** PERF-05：单次导入/拉取响应体最大字节数（防超大响应打爆内存） */
    @Min(value = 1, message = "audit.threat-intel.max-import-bytes 必须 >= 1")
    @Max(value = 1073741824, message = "audit.threat-intel.max-import-bytes 不能超过 1GB")
    private int maxImportBytes = 10 * 1024 * 1024;

    /** FUN-01：MISP/TAXII 分页最大页数（防死循环） */
    @Min(value = 1, message = "audit.threat-intel.max-feed-pages 必须 >= 1")
    @Max(value = 10000, message = "audit.threat-intel.max-feed-pages 不能超过 10000")
    private int maxFeedPages = 50;

    /** FUN-01：单页响应体最大字节数（默认 8MB） */
    @Min(value = 1, message = "audit.threat-intel.max-feed-page-bytes 必须 >= 1")
    @Max(value = 1073741824, message = "audit.threat-intel.max-feed-page-bytes 不能超过 1GB")
    private int maxFeedPageBytes = 8 * 1024 * 1024;

    /** FUN-01：单次分页拉取累计响应体最大字节数（默认 64MB） */
    @Min(value = 1, message = "audit.threat-intel.max-feed-total-bytes 必须 >= 1")
    @Max(value = 2147483647, message = "audit.threat-intel.max-feed-total-bytes 超出上限")
    private int maxFeedTotalBytes = 64 * 1024 * 1024;

    /** FUN-01：MISP 每页拉取条数（page/limit 翻页） */
    @Min(value = 1, message = "audit.threat-intel.misp-page-size 必须 >= 1")
    @Max(value = 10000, message = "audit.threat-intel.misp-page-size 不能超过 10000")
    private int mispPageSize = 100;

    /** 命中记录保留天数（0 表示不清理） */
    @Min(value = 0, message = "audit.threat-intel.hit-retention-days 不能为负数")
    @Max(value = 36500, message = "audit.threat-intel.hit-retention-days 不能超过 36500")
    private int hitRetentionDays = 90;

    /** IOC 匹配候选字段（归一化事件字段名） */
    private List<String> matchFields = new ArrayList<>(List.of(
            "sourceIp", "destIp", "userName", "hostName", "url"));

    /** 提权告警的接收角色（占位，实际由 AlertService 分发） */
    @NotBlank(message = "audit.threat-intel.alert-type 不能为空")
    private String alertType = "威胁情报命中";

    /** R2 新 IOC 入库后是否自动回溯近 N 天日志（异步执行；默认开启，失败不影响入库） */
    private boolean retroHuntAuto = true;

    /** R2 回溯天数（默认近 7 天） */
    @Min(value = 1, message = "audit.threat-intel.retro-hunt-days 必须 >= 1")
    @Max(value = 365, message = "audit.threat-intel.retro-hunt-days 不能超过 365")
    private int retroHuntDays = 7;

    /** R2 单次回溯最多处理的 IOC 数（防大批量导入拖垮检索引擎） */
    @Min(value = 1, message = "audit.threat-intel.retro-hunt-max-iocs 必须 >= 1")
    @Max(value = 10000, message = "audit.threat-intel.retro-hunt-max-iocs 不能超过 10000")
    private int retroHuntMaxIocs = 20;

    /** R2 单个 IOC 回溯源日志条数（每页样本数上限） */
    @Min(value = 1, message = "audit.threat-intel.retro-hunt-sample-limit 必须 >= 1")
    @Max(value = 10000, message = "audit.threat-intel.retro-hunt-sample-limit 不能超过 10000")
    private int retroHuntSampleLimit = 50;

    // ===== G7 MISP / TAXII 外部情报源（默认全部关闭） =====
    private boolean mispEnabled = false;
    @Pattern(regexp = "^$|^https?://.+", message = "audit.threat-intel.misp-url 必须以 http:// 或 https:// 开头")
    private String mispUrl = "";
    /** API Key 支持 gcm: 密文（CloudSecretCipher）或历史明文；禁止出现在日志/前端 */
    private String mispApiKey = "";
    private boolean taxiiEnabled = false;
    @Pattern(regexp = "^$|^https?://.+", message = "audit.threat-intel.taxii-url 必须以 http:// 或 https:// 开头")
    private String taxiiUrl = "";
    private String taxiiApiKey = "";

    @AssertTrue(message = "启用 MISP 时必须配置 audit.threat-intel.misp-url")
    public boolean isMispConfigValid() {
        return !mispEnabled || (mispUrl != null && !mispUrl.isBlank());
    }

    @AssertTrue(message = "启用 TAXII 时必须配置 audit.threat-intel.taxii-url")
    public boolean isTaxiiConfigValid() {
        return !taxiiEnabled || (taxiiUrl != null && !taxiiUrl.isBlank());
    }
}
