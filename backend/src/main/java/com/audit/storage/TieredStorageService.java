package com.audit.storage;

import com.audit.config.StorageTierProperties;
import com.audit.pattern.builder.IlmPolicyBuilder;
import com.audit.pattern.strategy.StorageTierContext;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 【外观模式】分层存储服务
 *
 * 对上层提供统一 API：写入/检索/生命周期策略生成/成本估算，
 * 内部委托给策略上下文与建造者，屏蔽分层复杂度。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class TieredStorageService {

    private final StorageTierContext tierContext;
    private final StorageTierProperties properties;
    private final IlmPolicyBuilder ilmPolicyBuilder;

    /** 写入日志（自动按年龄选层 + 按流校验 TTL） */
    public String write(int ageDays, String stream, List<Map<String, Object>> records) {
        return tierContext.write(ageDays, stream, records);
    }

    /** 检索日志（自动按年龄选层，按需解压） */
    public List<Map<String, Object>> query(int ageDays, Map<String, Object> condition) {
        return tierContext.query(ageDays, condition);
    }

    /** 生成 ILM 生命周期策略 JSON（热1天->温30天->冻结60天->删除） */
    public String generateIlmPolicy() {
        // 配置缺失时使用默认值兜底，避免管理页因个别分层未配置直接 500
        StorageTierProperties.Tier hot = tierOrDefault("hot");
        StorageTierProperties.Tier warm = tierOrDefault("warm");
        StorageTierProperties.Tier frozen = tierOrDefault("frozen");
        StorageTierProperties.Tier archive = tierOrDefault("archive");
        return ilmPolicyBuilder.create()
                .hot(hot.getRetentionDays(), hot.getReplicas())
                .warm(warm.getRetentionDays(), warm.getReplicas())
                .cold(frozen.getRetentionDays(), properties.getBucket(), "frozen-snapshot")
                .delete(archive.getRetentionDays())
                .build();
    }

    private StorageTierProperties.Tier tierOrDefault(String name) {
        return properties.getTiers().getOrDefault(name, new StorageTierProperties.Tier());
    }

    /** 分层配置总览（大屏/管理页展示） */
    public Map<String, Object> overview() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("tieringEnabled", properties.isTieringEnabled());
        m.put("compression", properties.getCompression());
        m.put("bucket", properties.getBucket());

        List<Map<String, Object>> tiers = properties.getTiers().entrySet().stream().map(e -> {
            Map<String, Object> t = new LinkedHashMap<>();
            t.put("name", e.getKey());
            t.put("medium", e.getValue().getMedium());
            t.put("retentionDays", e.getValue().getRetentionDays());
            t.put("ilmPhase", e.getValue().getIlmPhase());
            t.put("readOnly", e.getValue().isReadOnly());
            t.put("costFactor", e.getValue().getCostFactor());
            return t;
        }).toList();
        m.put("tiers", tiers);
        m.put("streamPolicies", properties.getStreamPolicies());
        return m;
    }

    /** 成本模拟：全热存 vs 分层存储 */
    public Map<String, Object> costSimulation(long totalDocs) {
        Map<String, Long> dist = new LinkedHashMap<>();
        // 假设分布：热1天5%、温30天25%、冻结60天30%、归档40%
        dist.put("hot", (long) (totalDocs * 0.05));
        dist.put("warm", (long) (totalDocs * 0.25));
        dist.put("frozen", (long) (totalDocs * 0.30));
        dist.put("archive", (long) (totalDocs * 0.40));

        double tiered = tierContext.estimateCost(dist);
        double allHot = totalDocs * 1.0;
        double saving = allHot == 0 ? 0 : (1 - tiered / allHot) * 100;

        Map<String, Object> m = new LinkedHashMap<>();
        m.put("totalDocs", totalDocs);
        m.put("distribution", dist);
        m.put("allHotCost", allHot);
        m.put("tieredCost", tiered);
        m.put("savingPercent", String.format("%.1f%%", saving));
        m.put("compressionRatio", "30x");
        return m;
    }
}
