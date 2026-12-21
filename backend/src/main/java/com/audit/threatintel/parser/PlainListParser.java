package com.audit.threatintel.parser;

import com.audit.entity.ThreatIoc;
import com.audit.threatintel.IocNormalizer;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 纯文本黑名单解析器（Feodo ipblocklist 等）：每行一个指标，# 开头为注释。
 *
 * <p>同时兼容 CSV：取第一列作为指标值（URLhaus/SSLBL 的逗号分隔格式首列即指标）。
 * 限制单行长度与总行数，防止恶意超大响应导致内存/正则风险。</p>
 */
public class PlainListParser implements FeedParser {

    private static final int MAX_LINES = 200_000;
    private static final int MAX_LINE_LEN = 2048;

    @Override
    public List<ThreatIoc> parse(String raw, String defaultIocType, String source) {
        List<ThreatIoc> out = new ArrayList<>();
        if (raw == null || raw.isEmpty()) return out;
        Set<String> seen = new LinkedHashSet<>();
        int lines = 0;
        for (String line : raw.split("\\r?\\n")) {
            if (++lines > MAX_LINES) break;
            if (line.length() > MAX_LINE_LEN) continue;
            String v = line.trim();
            if (v.isEmpty() || v.startsWith("#")) continue;
            // CSV：取第一列
            int comma = v.indexOf(',');
            if (comma > 0) v = v.substring(0, comma).trim();
            String normalized = IocNormalizer.normalize(v);
            if (normalized == null || normalized.isEmpty() || !seen.add(normalized)) continue;
            String type = IocNormalizer.detectType(normalized);
            if (type == null) {
                // 黑名单明确给出类型时，接受未被 detectType 识别的值（如带 CIDR 特殊写法先用默认类型）
                if (defaultIocType == null || defaultIocType.isBlank()) continue;
                type = defaultIocType.toLowerCase(Locale.ROOT);
            }
            ThreatIoc ioc = new ThreatIoc();
            ioc.setIocType(type);
            ioc.setIocValue(normalized);
            ioc.setConfidence(80);
            ioc.setSeverity(4);
            ioc.setSource(source);
            ioc.setEnabled(1);
            out.add(ioc);
        }
        return out;
    }

    @Override
    public String format() {
        return "text";
    }
}
