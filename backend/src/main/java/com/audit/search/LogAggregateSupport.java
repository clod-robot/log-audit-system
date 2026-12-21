package com.audit.search;

import java.util.Set;

/**
 * 日志字段聚合（/logs/aggregate）的公共约束：字段白名单 + 条数上限。
 *
 * <p>白名单同时被 MySQL（XML 里按字段 choose 列名，杜绝拼接）与 ES（terms 聚合字段名）使用，
 * 两引擎对同一字段必须返回一致语义。</p>
 */
public final class LogAggregateSupport {

    /** 允许聚合的字段（与 AuditLog 结构化字段同名；text 字段如 rawMessage/extraJson 不允许聚合） */
    public static final Set<String> ALLOWED_FIELDS = Set.of(
            "logType", "sourceIp", "destIp", "userName", "hostName",
            "eventCategory", "eventName", "threatLevel", "parseStatus",
            "vendor", "product", "protocol");

    public static final int DEFAULT_SIZE = 10;
    public static final int MAX_SIZE = 50;

    private LogAggregateSupport() {
    }

    /** 校验并规范化字段名；非法抛 IllegalArgumentException（全局异常处理转 400） */
    public static String normalizeField(String field) {
        if (field == null || field.isBlank()) {
            throw new IllegalArgumentException("缺少聚合字段 field");
        }
        String f = field.trim();
        if (!ALLOWED_FIELDS.contains(f)) {
            throw new IllegalArgumentException("不支持的聚合字段: " + f + "（允许: " + ALLOWED_FIELDS + "）");
        }
        return f;
    }

    /** 校验并收敛条数：<=0 取默认 10，超过上限截到 50 */
    public static int normalizeSize(int size) {
        if (size <= 0) {
            return DEFAULT_SIZE;
        }
        return Math.min(size, MAX_SIZE);
    }
}
