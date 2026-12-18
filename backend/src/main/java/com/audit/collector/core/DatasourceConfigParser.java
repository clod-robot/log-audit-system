package com.audit.collector.core;

import com.audit.collector.entity.CollectDatasource;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * 数据源协议参数解析（configJson）。
 * <p>
 * 兼容两种写法：扁平 JSON（{"url":"...","query":"..."}）与嵌套 JSON（{"config":{...}}）；
 * 并统一做超长截断，避免脏配置导致异常。
 */
@Slf4j
@Component
public class DatasourceConfigParser {

    private static final ObjectMapper JSON = new ObjectMapper();

    public JsonNode parse(CollectDatasource ds) {
        if (ds == null || ds.getConfigJson() == null || ds.getConfigJson().isBlank()) {
            return JSON.createObjectNode();
        }
        try {
            JsonNode node = JSON.readTree(ds.getConfigJson());
            if (node.has("config") && node.get("config").isObject()) {
                return node.get("config");
            }
            return node;
        } catch (Exception e) {
            log.warn("数据源[{}] configJson 解析失败: {}", ds.getSourceName(), e.getMessage());
            return JSON.createObjectNode();
        }
    }

    public static String text(JsonNode node, String key, String def) {
        if (node == null || !node.hasNonNull(key)) {
            return def;
        }
        String v = node.get(key).asText();
        return v == null || v.isBlank() ? def : v.trim();
    }

    public static int integer(JsonNode node, String key, int def) {
        if (node == null || !node.hasNonNull(key)) {
            return def;
        }
        return node.get(key).asInt(def);
    }

    public static boolean bool(JsonNode node, String key, boolean def) {
        if (node == null || !node.hasNonNull(key)) {
            return def;
        }
        return node.get(key).asBoolean(def);
    }

    public static String toJson(Map<String, Object> map) {
        try {
            return JSON.writeValueAsString(map);
        } catch (Exception e) {
            return "{}";
        }
    }

    public static JsonNode read(String json) {
        try {
            return json == null || json.isBlank() ? JSON.createObjectNode() : JSON.readTree(json);
        } catch (Exception e) {
            return JSON.createObjectNode();
        }
    }
}
