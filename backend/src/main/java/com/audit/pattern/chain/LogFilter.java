package com.audit.pattern.chain;

import java.util.List;
import java.util.Map;

/**
 * 【责任链模式】日志过滤器节点接口
 * 每个过滤器决定是否放行/转换日志，并传递给下一个节点。
 */
public interface LogFilter {

    /** 过滤器名称（同时用于排序） */
    String name();

    /**
     * 处理日志
     * @param records 输入日志
     * @param next    传递给下一个节点的函数
     * @return 处理后的日志
     */
    List<Map<String, Object>> doFilter(List<Map<String, Object>> records,
                                       LogFilterChain.ChainAware next);
}
