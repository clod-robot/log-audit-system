package com.audit.threatintel;

/**
 * 情报源内容解析失败：格式错误、字段缺失、内容截断或非预期结构。
 *
 * <p>与「合法但 0 条」区分：解析失败必须抛出本异常，调用方据此保留旧数据不动，
 * 绝不能把失败误判为空结果而清空既有 IOC。</p>
 */
public class FeedParseException extends RuntimeException {

    public FeedParseException(String message) {
        super(message);
    }

    public FeedParseException(String message, Throwable cause) {
        super(message, cause);
    }
}
