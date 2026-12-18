package com.audit.collector.cloud;

import com.audit.collector.cloud.CloudProviderClient.DiscoveredResource;
import com.fasterxml.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 云 API 响应通用解析：各家返回层级差异很大，这里以「实例ID字段」为锚点递归定位列表，
 * 避免为每个产品/版本硬编码 JSON 路径。
 */
public final class JsonExtract {

    private static final int MAX_DEPTH = 6;
    private static final int MAX_ITEMS = 5000;

    private JsonExtract() {
    }

    public static List<DiscoveredResource> resources(JsonNode root, String idField, String nameField,
                                                     String region, String productCode) {
        List<JsonNode> nodes = findObjects(root, idField);
        List<DiscoveredResource> out = new ArrayList<>();
        for (JsonNode n : nodes) {
            String id = n.path(idField).asText(null);
            if (id == null || id.isBlank()) {
                continue;
            }
            String name = nameField == null ? null : n.path(nameField).asText(null);
            if (name == null || name.isBlank()) {
                name = firstText(n, "Name", "name", "InstanceName", "instanceName", "Instance_name",
                        "Description", "description", "Remark");
            }
            Map<String, Object> attrs = new LinkedHashMap<>();
            attrs.put("region", region);
            attrs.put("product", productCode);
            n.fields().forEachRemaining(e -> {
                if (attrs.size() < 48) {
                    JsonNode v = e.getValue();
                    attrs.put(e.getKey(), v.isValueNode() ? v.asText() : v.toString());
                }
            });
            out.add(new DiscoveredResource(id, name == null ? id : name, region, attrs));
        }
        if (out.isEmpty() && root != null && root.isObject() && root.hasNonNull(idField)) {
            String id = root.path(idField).asText();
            String name = nameField == null ? id : root.path(nameField).asText(id);
            out.add(new DiscoveredResource(id, name, region, Map.of("region", region, "product", productCode)));
        }
        return out;
    }

    /** 递归查找「元素为对象且包含 idField」的数组 */
    public static List<JsonNode> findObjects(JsonNode node, String idField) {
        List<JsonNode> out = new ArrayList<>();
        collect(node, idField, out, 0);
        return out;
    }

    private static void collect(JsonNode node, String idField, List<JsonNode> out, int depth) {
        if (node == null || depth > MAX_DEPTH || out.size() >= MAX_ITEMS) {
            return;
        }
        if (node.isArray()) {
            for (JsonNode item : node) {
                if (item.isObject() && item.hasNonNull(idField)) {
                    out.add(item);
                }
            }
            if (!out.isEmpty()) {
                return;
            }
            for (JsonNode item : node) {
                collect(item, idField, out, depth + 1);
            }
        } else if (node.isObject()) {
            node.elements().forEachRemaining(child -> collect(child, idField, out, depth + 1));
        }
    }

    /** 取字段下的字符串数组（如 SLS 的 logstores） */
    public static List<String> stringArray(JsonNode root, String field) {
        List<String> out = new ArrayList<>();
        JsonNode arr = root == null ? null : root.path(field);
        if (arr != null && arr.isArray()) {
            for (JsonNode n : arr) {
                out.add(n.asText());
            }
            return out;
        }
        // 兼容 {"logstores":["a","b"]} 被包在其他层级的情况
        if (root != null && root.isObject()) {
            for (JsonNode child : root) {
                if (child.isArray() && !child.isEmpty() && child.get(0).isTextual()) {
                    for (JsonNode n : child) {
                        out.add(n.asText());
                    }
                    return out;
                }
            }
        }
        return out;
    }

    public static String firstText(JsonNode node, String... keys) {
        for (String k : keys) {
            if (node.hasNonNull(k) && node.get(k).isValueNode()) {
                return node.get(k).asText();
            }
        }
        return null;
    }

    public static Map<String, Object> toMap(JsonNode n) {
        Map<String, Object> m = new LinkedHashMap<>();
        if (n == null) {
            return m;
        }
        n.fields().forEachRemaining(e -> {
            JsonNode v = e.getValue();
            m.put(e.getKey(), v.isValueNode() ? v.asText() : v.toString());
        });
        return m;
    }
}
