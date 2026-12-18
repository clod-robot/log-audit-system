package com.audit.pattern.strategy;

import com.audit.config.StorageTierProperties.Tier;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;

/**
 * 【策略模式-具体策略】热层：SSD 存储最近 24 小时日志
 * 支撑实时告警与故障排查，写入 ES 热节点，保留 1 天。
 */
@Slf4j
@Component
public class HotTierStrategy implements StorageTierStrategy {

    @Override
    public String name() { return "hot"; }

    @Override
    public boolean supports(int ageDays) { return ageDays <= 1; }

    @Override
    public String write(List<Map<String, Object>> records, Tier tier) {
        String index = "audit-log-hot-" + java.time.LocalDate.now();
        log.info("[热层] 写入 {} 条日志 -> ES SSD 索引 {}（实时可查，用于告警与排障）",
                records.size(), index);
        // 生产：Elasticsearch bulk API 写入热节点（SSD）
        return index;
    }

    @Override
    public List<Map<String, Object>> query(Map<String, Object> condition, Tier tier) {
        log.info("[热层] 秒级全文检索，条件={}", condition);
        // 生产：ES terms/range 聚合查询
        return List.of();
    }
}
