package com.audit.pattern.chain;

import org.springframework.stereotype.Component;

import java.util.*;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * 内置过滤器集合（责任链的具体节点）
 */
public final class BuiltinFilters {

    /** 去重过滤器：按指纹去重 */
    @Component
    public static class DedupFilter implements LogFilter {
        @Override public String name() { return "dedup"; }
        @Override
        public List<Map<String, Object>> doFilter(List<Map<String, Object>> records, LogFilterChain.ChainAware next) {
            Map<String, Map<String, Object>> unique = new LinkedHashMap<>();
            for (Map<String, Object> r : records) {
                Object fp = r.get("fingerprint");
                if (fp == null) {
                    // 原实现 String.valueOf(null)="null"，会把所有无指纹记录去重成一条，造成日志丢失
                    unique.put("__nofp__" + unique.size(), r);
                } else {
                    unique.putIfAbsent(String.valueOf(fp), r);
                }
            }
            return next.doNext(new ArrayList<>(unique.values()));
        }
    }

    /** 噪声过滤：剔除心跳/健康检查日志 */
    @Component
    public static class NoiseFilter implements LogFilter {
        private static final Set<String> NOISE = Set.of("healthcheck", "ping", "heartbeat", "keepalive");
        @Override public String name() { return "noise"; }
        @Override
        public List<Map<String, Object>> doFilter(List<Map<String, Object>> records, LogFilterChain.ChainAware next) {
            List<Map<String, Object>> kept = records.stream()
                    .filter(r -> !NOISE.contains(String.valueOf(r.getOrDefault("eventName", "")).toLowerCase()))
                    .collect(Collectors.toList());
            return next.doNext(kept);
        }
    }

    /** 敏感脱敏：手机号/身份证脱敏（同时覆盖 message 与 rawMessage，使用预编译正则） */
    @Component
    public static class MaskFilter implements LogFilter {
        private static final Pattern PHONE = Pattern.compile("(?<!\\d)(1[3-9]\\d)\\d{4}(\\d{4})(?!\\d)");
        private static final Pattern ID_CARD = Pattern.compile("(?<![0-9A-Za-z])(\\d{6})\\d{8}(\\d{3}[0-9Xx])(?![0-9A-Za-z])");

        @Override public String name() { return "mask"; }
        @Override
        public List<Map<String, Object>> doFilter(List<Map<String, Object>> records, LogFilterChain.ChainAware next) {
            for (Map<String, Object> r : records) {
                mask(r, "message");
                mask(r, "rawMessage");
            }
            return next.doNext(records);
        }

        private static void mask(Map<String, Object> record, String field) {
            Object value = record.get(field);
            if (value instanceof String s) {
                String masked = ID_CARD.matcher(PHONE.matcher(s).replaceAll("$1****$2")).replaceAll("$1********$2");
                record.put(field, masked);
            }
        }
    }

    /** 字段补全：补充采集时间、来源 */
    @Component
    public static class EnrichFilter implements LogFilter {
        @Override public String name() { return "enrich"; }
        @Override
        public List<Map<String, Object>> doFilter(List<Map<String, Object>> records, LogFilterChain.ChainAware next) {
            for (Map<String, Object> r : records) {
                r.putIfAbsent("collectTime", System.currentTimeMillis());
                r.putIfAbsent("collector", "netty-syslog");
            }
            return next.doNext(records);
        }
    }
}
