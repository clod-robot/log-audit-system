package com.audit.pattern.strategy;

import com.audit.config.StorageTierProperties.Tier;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;

/**
 * 【策略模式-具体策略】冻结层：对象存储 + 可搜索快照（searchable snapshot）
 *
 * 超过 1 天的数据通过 ILM 自动转为冻结层，成本可降至全热存的 1/16。
 * 使用 ES 可搜索快照将索引卸载到对象存储（S3/MinIO），查询时按需加载。
 */
@Slf4j
@Component
public class FrozenTierStrategy implements StorageTierStrategy {

    @Override
    public String name() { return "frozen"; }

    @Override
    public boolean supports(int ageDays) { return ageDays > 30 && ageDays <= 60; }

    @Override
    public String write(List<Map<String, Object>> records, Tier tier) {
        String snapshot = "searchable-snap-" + System.currentTimeMillis();
        log.info("[冻结层] {} 条日志转为可搜索快照 {} -> 对象存储，成本约为热存的 {:.0f}/1",
                records.size(), snapshot, 1 / tier.getCostFactor());
        // 生产：ILM allocate + searchable_snapshot action
        return snapshot;
    }

    @Override
    public List<Map<String, Object>> query(Map<String, Object> condition, Tier tier) {
        log.info("[冻结层] 可搜索快照检索（冷数据，延迟略高），条件={}", condition);
        return List.of();
    }
}
