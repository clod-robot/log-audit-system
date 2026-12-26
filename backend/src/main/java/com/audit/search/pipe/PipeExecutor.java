package com.audit.search.pipe;

import com.audit.query.AuditLogQuery;

import java.util.List;
import java.util.Map;

/**
 * 管道执行器双引擎契约：两个实现返回完全相同的行结构，便于对照测试与前端消费。
 */
public interface PipeExecutor {

    String engine();

    /** 扫描原始日志行（字段白名单），已叠加数据范围与管道过滤 */
    List<Map<String, Object>> scan(AuditLogQuery base, PipeModel.Query pipe, int limit);

    /** stats 聚合：返回 val（分组键）、count（条数）、metric（sum/avg/min/max 值） */
    List<Map<String, Object>> aggregate(AuditLogQuery base, PipeModel.Query pipe, int limit);

    /** 下推 LIMIT/size = min(调用方上限, top N, head N)，确保 head/top 在执行前生效 */
    static int effectiveLimit(PipeModel.Query pipe, int limit) {
        int n = Math.max(1, limit);
        if (pipe.top() != null) n = Math.min(n, pipe.top());
        if (pipe.head() != null) n = Math.min(n, pipe.head());
        return Math.max(1, n);
    }
}
