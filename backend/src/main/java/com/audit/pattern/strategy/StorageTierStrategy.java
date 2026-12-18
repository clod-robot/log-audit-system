package com.audit.pattern.strategy;

import com.audit.config.StorageTierProperties.Tier;

import java.util.Map;

/**
 * 【策略模式】存储分层策略接口
 *
 * 不同"年龄"的日志采用不同的存储与检索策略，算法族可互相替换。
 * Context（TieredStorageContext）负责根据日志年龄选择具体策略。
 */
public interface StorageTierStrategy {

    /** 策略名称，对应配置中的层名 */
    String name();

    /** 是否适用于该日志年龄（天） */
    boolean supports(int ageDays);

    /**
     * 写入日志到该层
     * @param records 日志批次
     * @param tier    该层配置
     * @return 存储位置标识（索引名/对象key/快照ID）
     */
    String write(java.util.List<Map<String, Object>> records, Tier tier);

    /**
     * 检索日志
     * @param condition 查询条件
     * @param tier      该层配置
     * @return 结果列表
     */
    java.util.List<Map<String, Object>> query(Map<String, Object> condition, Tier tier);

    /** 该层成本系数（相对全热存） */
    default double costFactor(Tier tier) {
        return tier.getCostFactor();
    }
}
