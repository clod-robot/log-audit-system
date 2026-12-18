package com.audit.normalizer.parser;

import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.ZonedDateTime;

/**
 * 解析器共用的时间解析工具（避免各厂商解析器重复实现）。
 *
 * <p>兼容 ISO8601 的 Z / ±08:00 / ±0800 时区写法与毫秒/纳秒小数位；
 * 无时区时按本地时间解析。解析失败返回 null，由调用方决定回退策略。</p>
 */
final class NormalizationTime {

    private NormalizationTime() {
    }

    static LocalDateTime tryParse(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        String text = value.trim().replace(' ', 'T');
        try {
            if (text.length() == 10 && text.charAt(4) == '-') {
                return LocalDateTime.parse(text + "T00:00:00");
            }
            if (text.endsWith("Z") || text.endsWith("z")) {
                return ZonedDateTime.parse(text).withZoneSameInstant(ZoneId.systemDefault()).toLocalDateTime();
            }
            int sign = timezoneSign(text);
            if (sign > 10) {
                String timePart = text.substring(0, sign);
                String zone = text.substring(sign);
                if (zone.length() == 5 && zone.indexOf(':') < 0) {
                    zone = zone.substring(0, 3) + ":" + zone.substring(3);
                }
                return OffsetDateTime.parse(timePart + zone)
                        .atZoneSameInstant(ZoneId.systemDefault()).toLocalDateTime();
            }
            String local = text.length() > 19 ? text.substring(0, 19) : text;
            return LocalDateTime.parse(local);
        } catch (Exception e) {
            try {
                String local = text.length() > 26 ? text.substring(0, 26) : text;
                return LocalDateTime.parse(local);
            } catch (Exception ignore) {
                return null;
            }
        }
    }

    /** 找到时区符号位置（跳过日期中的 '-'） */
    private static int timezoneSign(String text) {
        for (int i = Math.min(10, text.length() - 1); i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '+' || c == '-') {
                return i;
            }
        }
        return -1;
    }
}
