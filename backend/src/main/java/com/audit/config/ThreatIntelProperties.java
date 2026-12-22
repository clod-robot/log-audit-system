package com.audit.config;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * 威胁情报配置（对应 application.yml 的 audit.threat-intel 节点）。
 *
 * <p>默认关闭匹配与自动拉取：生产环境需先确认出站白名单放通情报源域名，并配置好
 * 情报源鉴权后，再显式打开 enabled。这是 fail-closed 原则的延续。</p>
 */
@Data
@Component
@ConfigurationProperties(prefix = "audit.threat-intel")
public class ThreatIntelProperties {

    /** 威胁情报匹配总开关 */
    private boolean enabled = false;

    /** 命中提权的最低置信度（低于此值只留痕不告警） */
    private int minConfidence = 70;

    /** 命中提权告警的最低风险分 */
    private int minRiskScore = 60;

    /** 同一 IOC + 事件 去重窗口（秒） */
    private int dedupWindowSeconds = 300;

    /** 缓存刷新间隔（秒） */
    private int cacheRefreshSeconds = 60;

    /** 自动拉取开关（默认关，需放通出站白名单） */
    private boolean feedPullEnabled = false;

    /** 单次拉取超时毫秒 */
    private int pullTimeoutMs = 30000;

    /** 命中记录保留天数（0 表示不清理） */
    private int hitRetentionDays = 90;

    /** IOC 匹配候选字段（归一化事件字段名） */
    private List<String> matchFields = new ArrayList<>(List.of(
            "sourceIp", "destIp", "userName", "hostName", "url"));

    /** 提权告警的接收角色（占位，实际由 AlertService 分发） */
    private String alertType = "威胁情报命中";

    /** R2 新 IOC 入库后是否自动回溯近 N 天日志（异步执行；默认开启，失败不影响入库） */
    private boolean retroHuntAuto = true;

    /** R2 回溯天数（默认近 7 天） */
    private int retroHuntDays = 7;

    /** R2 单次回溯最多处理的 IOC 数（防大批量导入拖垮检索引擎） */
    private int retroHuntMaxIocs = 20;

    /** R2 单个 IOC 回溯源日志条数（每页样本数上限） */
    private int retroHuntSampleLimit = 50;

    // ===== G7 MISP / TAXII 外部情报源（默认全部关闭） =====
    private boolean mispEnabled = false;
    private String mispUrl = "";
    /** API Key 支持 gcm: 密文（CloudSecretCipher）或历史明文；禁止出现在日志/前端 */
    private String mispApiKey = "";
    private boolean taxiiEnabled = false;
    private String taxiiUrl = "";
    private String taxiiApiKey = "";
}
