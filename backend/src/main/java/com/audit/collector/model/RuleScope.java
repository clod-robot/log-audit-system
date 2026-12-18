package com.audit.collector.model;

/**
 * 自动化采集编排的三种资源匹配模式
 */
public enum RuleScope {

    /** 全部资源：账号下所有区域、所有实例均自动采集 */
    ALL,
    /** 实例过滤：仅采集显式指定的实例 ID 列表 */
    INSTANCE_FILTER,
    /** 属性过滤：按实例属性（标签/规格/引擎版本/名称正则等）动态匹配，新实例自动纳入 */
    ATTRIBUTE_FILTER;

    public static RuleScope of(String v) {
        if (v == null || v.isBlank()) {
            return ALL;
        }
        try {
            return valueOf(v.trim().toUpperCase());
        } catch (IllegalArgumentException e) {
            return ALL;
        }
    }
}
