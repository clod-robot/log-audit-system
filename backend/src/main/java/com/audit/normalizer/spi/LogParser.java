package com.audit.normalizer.spi;

import com.audit.normalizer.model.ParseContext;
import com.audit.normalizer.model.ParseResult;

/**
 * 【SPI + 责任链】日志解析器
 *
 * <p>多级解析引擎按 {@link #order()} 顺序执行：先强结构化格式（JSON/CEF/LEEF），
 * 再协议格式（Syslog），最后词法 Grok / CSV / DP 模板兜底。
 * {@link #score(ParseContext)} 用于快速预判，返回 0 表示当前报文不适用，避免无谓正则开销。</p>
 */
public interface LogParser {

    /** 解析器唯一名称（写入 parseStatus/parserName，便于回溯） */
    String name();

    /** 执行顺序，值越小优先级越高 */
    int order();

    /** 预判适用度 0~1；0 表示跳过 */
    double score(ParseContext context);

    /** 执行解析；不适用或失败返回 null */
    ParseResult parse(ParseContext context);
}
