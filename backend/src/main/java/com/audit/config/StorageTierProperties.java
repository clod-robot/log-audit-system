package com.audit.config;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 存储分层配置属性（对应 application.yml 中的 audit.storage 节点）
 *
 * 三级分层模型：
 *   hot     热层    SSD，最近 1 天，支撑实时告警与故障排查
 *   warm    低频层  30 天，可搜索快照
 *   frozen  冻结层  对象存储 + 可搜索快照，成本可降至全热存 1/16
 *   archive 归档层  对象存储只读，60~3650 天可配，按需解压
 */
@Data
@Component
@ConfigurationProperties(prefix = "audit.storage")
public class StorageTierProperties {

    /** 是否启用智能分层 */
    private boolean tieringEnabled = true;

    /** 压缩策略：differential / dictionary / columnar */
    private String compression = "dictionary";

    /** 对象存储桶（冻结层/归档层） */
    private String bucket = "audit-archive";

    /** 各分层定义：名称 -> 配置 */
    private Map<String, Tier> tiers = new LinkedHashMap<>();

    /** 按日志流的保留策略（不同流不同 TTL） */
    private List<StreamPolicy> streamPolicies = new ArrayList<>();

    @Data
    public static class Tier {
        /** 存储介质：ssd / object / snapshot */
        private String medium = "ssd";
        /** 保留天数 */
        private int retentionDays = 1;
        /** 是否只读 */
        private boolean readOnly = false;
        /** 是否按需解压 */
        private boolean decompressOnDemand = false;
        /** ES ILM 阶段名：hot / warm / cold / frozen / delete */
        private String ilmPhase = "hot";
        /** 分片数 */
        private int replicas = 1;
        /** 成本系数（相对热存，用于成本估算） */
        private double costFactor = 1.0;
    }

    @Data
    public static class StreamPolicy {
        /** 日志流名称，如 core-business / debug / security */
        private String stream;
        /** 该流的保留天数 */
        private int retentionDays;
        /** 该流跳过的分层（直接归档） */
        private List<String> skipTiers = new ArrayList<>();
    }

    /** 根据保留天数查找匹配的层（策略模式选择入口） */
    public Tier resolveTier(int ageDays) {
        Tier matched = null;
        for (Tier tier : tiers.values()) {
            if (ageDays <= tier.getRetentionDays()) {
                matched = tier;
                break;
            }
        }
        return matched != null ? matched : tiers.get("archive");
    }

    /** 根据流名称查找保留策略 */
    public StreamPolicy resolveStream(String stream) {
        return streamPolicies.stream()
                .filter(p -> p.getStream().equalsIgnoreCase(stream))
                .findFirst().orElse(null);
    }
}
