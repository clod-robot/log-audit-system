package com.audit.threatintel.parser;

import com.audit.entity.ThreatIoc;

import java.util.List;

/**
 * 情报源内容解析器：把拉取到的原始文本解析为 IOC 列表。
 *
 * <p>各实现只做纯解析，不做网络 I/O、不写库——便于单测，也保证 SSRF 防护集中在
 * 拉取层（SsrfSafeHttpClient）一处。</p>
 */
public interface FeedParser {

    /** 解析原始内容为 IOC 列表；format 见 threat_feed.feed_format */
    List<ThreatIoc> parse(String raw, String defaultIocType, String source);

    /** 支持的格式标识 */
    String format();
}
