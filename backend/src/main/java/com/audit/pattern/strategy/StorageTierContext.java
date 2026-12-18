package com.audit.pattern.strategy;

import com.audit.config.StorageTierProperties;
import com.audit.config.StorageTierProperties.Tier;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;

/**
 * 【策略模式-上下文 Context + 简单工厂】
 * 根据日志"年龄"自动选择存储分层策略，对调用方屏蔽策略切换细节。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class StorageTierContext {

    private final List<StorageTierStrategy> strategies;
    private final StorageTierProperties properties;

    /** 根据日志年龄选择策略（策略选择核心） */
    public StorageTierStrategy select(int ageDays) {
        if (!properties.isTieringEnabled()) {
            return strategies.stream().filter(s -> s.name().equals("hot")).findFirst().orElse(strategies.get(0));
        }
        return strategies.stream()
                .filter(s -> s.supports(ageDays))
                .findFirst()
                .orElse(strategies.stream().filter(s -> s.name().equals("archive")).findFirst().orElse(strategies.get(0)));
    }

    /** 按名称获取策略（用于 ILM 流转指定目标层） */
    public StorageTierStrategy selectByName(String name) {
        return strategies.stream()
                .filter(s -> s.name().equalsIgnoreCase(name))
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException("未知存储层: " + name));
    }

    /** 统一写入入口：年龄 -> 策略 -> 层配置 */
    public String write(int ageDays, String stream, List<Map<String, Object>> records) {
        // 按流保留策略校验（不同流不同 TTL）
        StorageTierProperties.StreamPolicy sp = properties.resolveStream(stream);
        if (sp != null && sp.getRetentionDays() < ageDays) {
            log.info("[保留策略] 流 {} 数据已超过 TTL {} 天，跳过写入（到期自动删除）", stream, sp.getRetentionDays());
            return "skipped-expired";
        }
        StorageTierStrategy strategy = select(ageDays);
        Tier tier = properties.getTiers().getOrDefault(strategy.name(), new Tier());
        return strategy.write(records, tier);
    }

    /** 统一检索入口 */
    public List<Map<String, Object>> query(int ageDays, Map<String, Object> condition) {
        StorageTierStrategy strategy = select(ageDays);
        Tier tier = properties.getTiers().getOrDefault(strategy.name(), new Tier());
        return strategy.query(condition, tier);
    }

    /** 成本估算：按各层数据量估算相对成本 */
    public double estimateCost(Map<String, Long> docsPerTier) {
        double total = 0;
        for (Map.Entry<String, Long> e : docsPerTier.entrySet()) {
            StorageTierStrategy s = selectByName(e.getKey());
            Tier tier = properties.getTiers().getOrDefault(e.getKey(), new Tier());
            total += e.getValue() * s.costFactor(tier);
        }
        return total;
    }
}
