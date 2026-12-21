package com.audit.search;

import com.audit.common.PageResult;
import com.audit.entity.AuditLog;
import com.audit.query.AuditLogQuery;

import java.util.Map;

/**
 * 审计日志检索引擎统一契约。
 *
 * <p>两个可落地的版本共享同一入口，通过 {@code audit.search.engine} 切换，避免两份重复代码：</p>
 * <ul>
 *   <li>{@code mysql}（版本A，默认）：纯 MySQL 精确过滤 + LIKE 模糊，组件精简，无 ES；
 *       实现见 {@link MySqlSearchEngine}。</li>
 *   <li>{@code elasticsearch}（版本B）：ES 全文检索（中文分词），MySQL 负责结构化与详情回填；
 *       实现见 {@link ElasticsearchSearchEngine}。</li>
 * </ul>
 *
 * <p>实现必须保证与 MySQL 版同样的<b>数据范围过滤</b>语义（见
 * {@link com.audit.security.DataScopeHelper.Scope}），不得越权返回数据。</p>
 */
public interface LogSearchEngine {

    /** 引擎标识，用于健康接口与日志 */
    String engineName();

    /**
     * 组合检索（分页）。
     *
     * @param q    检索条件（含数据范围 scope）
     * @param page 页码，从 1 开始
     * @param size 每页条数
     */
    PageResult<AuditLog> search(AuditLogQuery q, long page, long size);

    /**
     * 字段 TopN 聚合统计（/logs/aggregate）。两引擎返回结构一致：
     * {@code {"field": "<字段>", "buckets": [{"value": <值>, "count": <条数>}, ...]}}。
     * 仅允许 {@link LogAggregateSupport#ALLOWED_FIELDS} 白名单字段；数据范围过滤与 {@link #search} 一致。
     */
    Map<String, Object> aggregate(AuditLogQuery q, String field, int size);

    /** 引擎运行时是否可用（版本B在 ES 不可达时返回 false，便于降级告警） */
    default boolean isAvailable() {
        return true;
    }
}
