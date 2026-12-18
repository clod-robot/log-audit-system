package com.audit.query;

import com.audit.security.DataScopeHelper;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 审计日志检索条件（供 mapper.xml 的动态 SQL 使用）。
 *
 * <p>所有字段为 null 时不参与过滤；扩展维度通过 {@link Dim} 列表传入，
 * 由 XML 以 {@code <foreach>} 展开为 JSON_EXTRACT 条件，字段名走白名单校验。
 */
public class AuditLogQuery {

    /** 关键词（全文模糊，命中原文/用户名/事件名/源 IP/目的 IP） */
    public String keyword;
    /** 单条查询主键（详情/原文，配合数据范围校验） */
    public Long id;
    public LocalDateTime startTime;
    public LocalDateTime endTime;
    public String logType;
    public String sourceIp;
    public String destIp;
    public String userName;
    public String hostName;
    public String eventCategory;
    public String eventName;
    public String vendor;
    public String product;
    public String protocol;
    public String parseStatus;
    public Integer threatLevel;
    public Integer minRisk;
    /** eq / like / gt / lt */
    public List<Dim> dimensions;
    /** 数据范围（null 表示不过滤） */
    public DataScopeHelper.Scope scope;
    public long offset;
    public long limit = 20;

    /** 扩展维度条件 */
    public static class Dim {
        public String field;
        public String op;
        public String value;

        public Dim() {
        }

        public Dim(String field, String op, String value) {
            this.field = field;
            this.op = op;
            this.value = value;
        }

        public String getField() {
            return field;
        }

        public String getOp() {
            return op;
        }

        public String getValue() {
            return value;
        }
    }
}
