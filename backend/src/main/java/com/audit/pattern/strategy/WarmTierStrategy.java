package com.audit.pattern.strategy;

import com.audit.config.StorageTierProperties.Tier;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;

/**
 * 【策略模式-具体策略】低频层（warm）：30 天
 * 从热层滚动而来，降低副本数、使用更大段，仍可搜索。
 */
@Slf4j
@Component
public class WarmTierStrategy implements StorageTierStrategy {

    @Override
    public String name() { return "warm"; }

    @Override
    public boolean supports(int ageDays) { return ageDays > 1 && ageDays <= 30; }

    @Override
    public String write(List<Map<String, Object>> records, Tier tier) {
        String index = "audit-log-warm-" + java.time.LocalDate.now().minusDays(2);
        log.info("[低频层] 写入 {} 条 -> {}（ILM rollover，降低副本至 {}）",
                records.size(), index, tier.getReplicas());
        return index;
    }

    @Override
    public List<Map<String, Object>> query(Map<String, Object> condition, Tier tier) {
        log.info("[低频层] 检索条件={}", condition);
        return List.of();
    }
}
