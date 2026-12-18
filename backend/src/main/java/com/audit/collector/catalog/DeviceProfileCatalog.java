package com.audit.collector.catalog;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 设备品牌/型号识别库。
 * <p>
 * 数据来自 classpath:collector/device-profiles.json，按「厂商关键字 → 品牌 → 系列/型号」匹配，
 * 用于把来源不明的日志归因到具体品牌与型号，从而套用对应的解析规则与资产画像。
 * 企业可按同一 JSON 结构扩充自有品牌/型号，无需改代码。
 */
@Slf4j
@Component
public class DeviceProfileCatalog {

    private static final ObjectMapper JSON = new ObjectMapper();

    public record Brand(String name, String category, List<String> patterns, List<String> series) {
    }

    public record Identification(String vendor, String category, String model) {
    }

    private final List<Brand> brands = new ArrayList<>();
    private final Map<String, Brand> byPattern = new LinkedHashMap<>();

    @PostConstruct
    public void load() {
        try (InputStream in = new ClassPathResource("collector/device-profiles.json").getInputStream()) {
            JsonNode root = JSON.readTree(in);
            for (JsonNode b : root.path("brands")) {
                List<String> patterns = new ArrayList<>();
                b.path("patterns").forEach(p -> patterns.add(p.asText().toLowerCase()));
                List<String> series = new ArrayList<>();
                b.path("series").forEach(s -> series.add(s.asText()));
                Brand brand = new Brand(b.path("name").asText(), b.path("category").asText(), patterns, series);
                brands.add(brand);
                for (String p : patterns) {
                    byPattern.put(p, brand);
                }
            }
            log.info("设备品牌库加载完成：品牌 {} 个，型号/系列 {} 个", brands.size(), modelCount());
        } catch (Exception e) {
            log.warn("设备品牌库加载失败: {}", e.getMessage());
        }
    }

    /** 从日志内容与主机名识别品牌/型号 */
    public Identification identify(String raw, String hostname) {
        if (raw == null && hostname == null) {
            return null;
        }
        String text = ((hostname == null ? "" : hostname) + " " + (raw == null ? "" : raw)).toLowerCase();
        if (text.length() > 8000) {
            text = text.substring(0, 8000);
        }
        Brand best = null;
        int bestLen = 0;
        for (Map.Entry<String, Brand> e : byPattern.entrySet()) {
            if (text.contains(e.getKey()) && e.getKey().length() > bestLen) {
                best = e.getValue();
                bestLen = e.getKey().length();
            }
        }
        if (best == null) {
            return null;
        }
        String model = null;
        for (String s : best.series()) {
            if (text.contains(s.toLowerCase())) {
                model = s;
                break;
            }
        }
        return new Identification(best.name(), best.category(), model);
    }

    public List<Brand> brands() {
        return List.copyOf(brands);
    }

    public int brandCount() {
        return brands.size();
    }

    public int modelCount() {
        int n = 0;
        for (Brand b : brands) {
            n += b.series().size();
        }
        return n;
    }

    public Map<String, Integer> categoryStats() {
        Map<String, Integer> stats = new LinkedHashMap<>();
        for (Brand b : brands) {
            stats.merge(b.category(), 1, Integer::sum);
        }
        return stats;
    }
}
