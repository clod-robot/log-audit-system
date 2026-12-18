package com.audit.pattern.strategy;

import com.audit.config.StorageTierProperties.Tier;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;

/**
 * 【策略模式-具体策略】冷归档层：对象存储兜底合规审计日志
 *
 * 保存 60~3650 天可配；只读、按需解压，不占用计算资源。
 * 使用 Parquet 列式压缩格式归档到对象存储（成本最低）。
 */
@Slf4j
@Component
public class ArchiveTierStrategy implements StorageTierStrategy {

    @Override
    public String name() { return "archive"; }

    @Override
    public boolean supports(int ageDays) { return ageDays > 60; }

    @Override
    public String write(List<Map<String, Object>> records, Tier tier) {
        String objectKey = String.format("archive/year=%d/month=%02d/part-%d.parquet",
                java.time.LocalDate.now().getYear(),
                java.time.LocalDate.now().getMonthValue(),
                System.currentTimeMillis());
        log.info("[归档层] {} 条日志归档为 Parquet 列式文件 {}（只读/按需解压/保留{}天）",
                records.size(), objectKey, tier.getRetentionDays());
        // 生产：写 Parquet 到 S3/MinIO Glacier，按需 restore
        return objectKey;
    }

    @Override
    public List<Map<String, Object>> query(Map<String, Object> condition, Tier tier) {
        log.info("[归档层] 按需解压检索（会触发 restore，分钟级），条件={}", condition);
        return List.of();
    }
}
