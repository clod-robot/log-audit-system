package com.audit.threatintel;

import com.audit.collector.cloud.CloudSecretCipher;
import com.audit.config.ThreatIntelProperties;
import com.audit.entity.ThreatIoc;
import com.audit.security.SsrfSafeHttpClient;
import com.audit.threatintel.parser.MispFeedParser;
import com.audit.threatintel.parser.TaxiiFeedParser;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * MISP / TAXII 2.1 情报消费客户端。
 *
 * <p>URL 来自配置；API Key 支持 {@code gcm:} 密文（CloudSecretCipher），历史明文在读取时也走解密函数
 * 原样返回但绝不落日志。所有出站请求统一走 {@link SsrfSafeHttpClient}（DNS rebinding / 白名单防护），
 * 解析由纯 FeedParser 完成，结果走既有 importParsedIocs 幂等入库。</p>
 *
 * <p>FUN-01：TAXII 按响应 {@code more}/{@code next} 游标翻页；MISP 按 page/limit 翻页，
 * 直到返回数量小于 limit 或达到上限。所有翻页均受最大页数、最大 IOC 总数、单页/总响应字节上限保护，
 * 并检测重复游标防死循环；超限截断时记录 truncated 告警。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class MispTaxiiClient {

    private static final ObjectMapper JSON = new ObjectMapper();

    private final ThreatIntelProperties props;
    private final ThreatIntelService service;
    private final CloudSecretCipher cipher;

    /** 拉取 MISP 事件（feed_format=misp） */
    public int pullMisp() {
        return pull("MISP", props.isMispEnabled(), props.getMispUrl(), props.getMispApiKey(), "misp", "misp");
    }

    /** 拉取 TAXII 2.1 的 STIX Bundle（feed_format=taxii） */
    public int pullTaxii() {
        return pull("TAXII", props.isTaxiiEnabled(), props.getTaxiiUrl(), props.getTaxiiApiKey(), "taxii", "taxii");
    }

    private int pull(String name, boolean enabled, String url, String storedKey, String format, String source) {
        if (!enabled) throw new IllegalStateException(name + " 情报源未启用");
        if (url == null || url.isBlank()) throw new IllegalArgumentException(name + " 未配置地址");
        Map<String, String> headers = new HashMap<>();
        if (storedKey != null && !storedKey.isBlank()) {
            String key = decrypt(storedKey);
            if (!key.isBlank()) headers.put("Authorization", "Bearer " + key);
        }
        if ("taxii".equals(format)) {
            return pullTaxiiPages(name, url, headers, source);
        }
        if ("misp".equals(format)) {
            return pullMispPages(name, url, headers, source);
        }
        String body = fetch(name, url, headers);
        int count = service.importIocs(body, format, null, source, null);
        log.info("{} 情报拉取完成: 导入 {} 条 IOC", name, count);
        return count;
    }

    /** TAXII 2.1：按响应中的 more/next 游标持续拉取，直到无下一页或触发保护上限 */
    private int pullTaxiiPages(String name, String url, Map<String, String> headers, String source) {
        int maxPages = Math.max(1, props.getMaxFeedPages());
        int maxIocs = Math.max(1, props.getMaxIocsPerPull());
        int totalBytesLimit = Math.max(1, props.getMaxFeedTotalBytes());
        TaxiiFeedParser parser = new TaxiiFeedParser();
        List<ThreatIoc> collected = new ArrayList<>();
        Set<String> seenCursors = new HashSet<>();
        String cursor = null;
        int totalBytes = 0;
        boolean truncated = false;

        for (int page = 1; page <= maxPages; page++) {
            String pageUrl = cursor == null ? url : appendQuery(url, "next", cursor);
            String body = fetch(name, pageUrl, headers);
            totalBytes += body.getBytes(StandardCharsets.UTF_8).length;
            if (totalBytes > totalBytesLimit) {
                truncated = true;
                log.warn("{} 分页拉取累计响应体超过上限 {} 字节，已截断 truncated（第 {} 页）",
                        name, totalBytesLimit, page);
                break;
            }
            List<ThreatIoc> pageIocs = parser.parse(body, null, source);
            int remaining = maxIocs - collected.size();
            if (pageIocs.size() > remaining) {
                collected.addAll(pageIocs.subList(0, Math.max(0, remaining)));
                truncated = true;
                log.warn("{} 拉取 IOC 超过上限 {} 条，已截断 truncated", name, maxIocs);
                break;
            }
            collected.addAll(pageIocs);

            JsonNode root;
            try {
                root = JSON.readTree(body);
            } catch (Exception e) {
                throw new FeedParseException(name + " 分页响应 JSON 解析失败", e);
            }
            boolean hasMoreField = root != null && root.has("more");
            boolean more = hasMoreField && root.get("more").asBoolean(false);
            String next = root == null ? null : text(root.get("next"));
            if (hasMoreField && !more) break;
            if (next == null || next.isBlank()) {
                if (more) log.warn("{} 响应 more=true 但缺少 next 游标，停止翻页", name);
                break;
            }
            if (!seenCursors.add(next)) {
                log.warn("{} 分页游标重复/循环 next={}，停止翻页防止死循环", name, next);
                break;
            }
            if (collected.size() >= maxIocs) {
                truncated = true;
                log.warn("{} 拉取 IOC 达到上限 {} 条，已截断 truncated", name, maxIocs);
                break;
            }
            cursor = next;
            if (page >= maxPages) {
                truncated = true;
                log.warn("{} 达到最大页数 {}，已截断 truncated", name, maxPages);
                break;
            }
        }
        int count = service.importParsedIocs(collected, null);
        if (truncated) {
            log.warn("{} 分页拉取已截断 truncated，导入 {} 条 IOC", name, count);
        } else {
            log.info("{} 情报拉取完成: 导入 {} 条 IOC", name, count);
        }
        return count;
    }

    /** MISP：按 page/limit 翻页直到返回数量小于 limit 或达到保护上限 */
    private int pullMispPages(String name, String url, Map<String, String> headers, String source) {
        int maxPages = Math.max(1, props.getMaxFeedPages());
        int maxIocs = Math.max(1, props.getMaxIocsPerPull());
        int pageSize = Math.max(1, props.getMispPageSize());
        int totalBytesLimit = Math.max(1, props.getMaxFeedTotalBytes());
        MispFeedParser parser = new MispFeedParser();
        List<ThreatIoc> collected = new ArrayList<>();
        int totalBytes = 0;
        boolean truncated = false;

        for (int page = 1; page <= maxPages; page++) {
            String pageUrl = appendQuery(appendQuery(url, "page", String.valueOf(page)),
                    "limit", String.valueOf(pageSize));
            String body = fetch(name, pageUrl, headers);
            totalBytes += body.getBytes(StandardCharsets.UTF_8).length;
            if (totalBytes > totalBytesLimit) {
                truncated = true;
                log.warn("{} 分页拉取累计响应体超过上限 {} 字节，已截断 truncated（第 {} 页）",
                        name, totalBytesLimit, page);
                break;
            }
            List<ThreatIoc> pageIocs = parser.parse(body, null, source);
            int returned = countMispAttributes(body);
            int remaining = maxIocs - collected.size();
            if (pageIocs.size() > remaining) {
                collected.addAll(pageIocs.subList(0, Math.max(0, remaining)));
                truncated = true;
                log.warn("{} 拉取 IOC 超过上限 {} 条，已截断 truncated", name, maxIocs);
                break;
            }
            collected.addAll(pageIocs);
            if (returned < pageSize) break;
            if (collected.size() >= maxIocs) {
                truncated = true;
                log.warn("{} 拉取 IOC 达到上限 {} 条，已截断 truncated", name, maxIocs);
                break;
            }
            if (page >= maxPages) {
                truncated = true;
                log.warn("{} 达到最大页数 {}，已截断 truncated", name, maxPages);
                break;
            }
        }
        int count = service.importParsedIocs(collected, null);
        if (truncated) {
            log.warn("{} 分页拉取已截断 truncated，导入 {} 条 IOC", name, count);
        } else {
            log.info("{} 情报拉取完成: 导入 {} 条 IOC", name, count);
        }
        return count;
    }

    private String fetch(String name, String url, Map<String, String> headers) {
        int pageMaxBytes = Math.max(1, props.getMaxFeedPageBytes());
        SsrfSafeHttpClient.HttpResult result = SsrfSafeHttpClient.request(
                url, "GET", null, headers, props.getPullTimeoutMs(), pageMaxBytes);
        if (result.statusCode() < 200 || result.statusCode() >= 300) {
            throw new IllegalStateException(name + " 返回 HTTP " + result.statusCode());
        }
        return result.body() == null ? "" : result.body();
    }

    private static int countMispAttributes(String body) {
        try {
            JsonNode root = JSON.readTree(body);
            if (root == null) return 0;
            if (root.has("Event")) return attrCount(root.get("Event"));
            if (root.has("response") && root.get("response").isArray()) {
                int n = 0;
                for (JsonNode item : root.get("response")) {
                    n += attrCount(item.has("Event") ? item.get("Event") : item);
                }
                return n;
            }
            if (root.isArray()) {
                int n = 0;
                for (JsonNode item : root) {
                    n += attrCount(item.has("Event") ? item.get("Event") : item);
                }
                return n;
            }
            return root.has("Attribute") ? attrCount(root) : 0;
        } catch (Exception e) {
            return 0;
        }
    }

    private static int attrCount(JsonNode event) {
        JsonNode attrs = event == null ? null : event.get("Attribute");
        return attrs != null && attrs.isArray() ? attrs.size() : 0;
    }

    private static String appendQuery(String baseUrl, String key, String value) {
        String sep = baseUrl.contains("?") ? "&" : "?";
        return baseUrl + sep + key + "=" + URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static String text(JsonNode n) {
        return (n == null || !n.isValueNode()) ? null : n.asText();
    }

    private String decrypt(String stored) {
        try {
            return cipher.decrypt(stored);
        } catch (Exception e) {
            throw new IllegalStateException("情报源 API Key 解密失败，请检查加密配置", e);
        }
    }
}
