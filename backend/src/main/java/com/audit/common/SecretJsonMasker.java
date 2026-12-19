package com.audit.common;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * 敏感 JSON 配置的脱敏与「占位值回填」工具。
 *
 * <p>接口返回时把密码/密钥类字段替换为 {@code ******}，编辑表单原样回传时，
 * 再用库中旧值回填占位字段，避免更新配置时把真实密钥覆盖成星号。</p>
 */
public final class SecretJsonMasker {

    public static final String MASK = "******";
    private static final ObjectMapper JSON = new ObjectMapper();

    /** 归一化（小写、去下划线/连字符）后的敏感键集合 */
    private static final Set<String> SECRET_KEYS = Set.of(
            "password", "passwd", "pwd", "pass", "passphrase", "secret", "token", "authtoken",
            "accesstoken", "refreshtoken", "accesskey", "accesskeyid", "accesskeysecret",
            "secretkey", "secretid", "apikey", "apisecret", "privatekey", "clientsecret",
            "webhooksecret", "authorization", "credential", "credentials");

    private SecretJsonMasker() {
    }

    /** 结构感知脱敏：解析 JSON 并递归替换敏感键的值；非 JSON 文本整体打码 */
    public static String mask(String json) {
        if (json == null || json.isBlank()) {
            return json;
        }
        try {
            JsonNode root = JSON.readTree(json);
            if (root == null) {
                return json;
            }
            maskNode(root);
            return JSON.writeValueAsString(root);
        } catch (Exception e) {
            return MASK;
        }
    }

    /**
     * 合并敏感字段：incoming 中缺失、为空或为 {@code ******} 的敏感键，从 oldJson 回填。
     * 非 JSON 文本若为占位值则保留旧值；其余情况按新值保存。
     */
    public static String mergeSecrets(String oldJson, String incomingJson) {
        if (incomingJson == null) {
            return oldJson;
        }
        String trimmed = incomingJson.trim();
        if (trimmed.isEmpty() || MASK.equals(trimmed) || ("\"" + MASK + "\"").equals(trimmed)) {
            return oldJson == null || oldJson.isBlank() ? incomingJson : oldJson;
        }
        JsonNode incoming;
        try {
            incoming = JSON.readTree(incomingJson);
        } catch (Exception e) {
            // 非 JSON 配置：非占位值按新值保存
            return incomingJson;
        }
        if (incoming == null || !incoming.isObject()) {
            return incomingJson;
        }
        JsonNode old = null;
        if (oldJson != null && !oldJson.isBlank()) {
            try {
                old = JSON.readTree(oldJson);
            } catch (Exception ignored) {
                old = null;
            }
        }
        try {
            if (old != null && old.isObject()) {
                mergeObject(old, (ObjectNode) incoming);
            } else {
                dropMasked((ObjectNode) incoming);
            }
            return JSON.writeValueAsString(incoming);
        } catch (Exception e) {
            return incomingJson;
        }
    }

    private static void maskNode(JsonNode node) {
        if (node instanceof ObjectNode obj) {
            List<String> names = fieldNames(obj);
            for (String name : names) {
                JsonNode value = obj.get(name);
                if (isSecretKey(name) && value != null && !value.isContainerNode()) {
                    obj.put(name, MASK);
                } else if (value != null && value.isContainerNode()) {
                    maskNode(value);
                }
            }
        } else if (node instanceof ArrayNode arr) {
            arr.forEach(SecretJsonMasker::maskNode);
        }
    }

    private static void mergeObject(JsonNode oldObj, ObjectNode target) {
        List<String> names = fieldNames(target);
        for (String name : names) {
            JsonNode inVal = target.get(name);
            JsonNode oldVal = oldObj.get(name);
            if (isSecretKey(name)) {
                if (isPlaceholder(inVal)) {
                    if (oldVal != null && !oldVal.isNull() && !isPlaceholder(oldVal)) {
                        target.set(name, oldVal.deepCopy());
                    } else {
                        target.remove(name);
                    }
                }
            } else if (inVal instanceof ObjectNode childObj) {
                if (oldVal != null && oldVal.isObject()) {
                    mergeObject(oldVal, childObj);
                } else {
                    dropMasked(childObj);
                }
            } else if (inVal instanceof ArrayNode childArr) {
                if (oldVal != null && oldVal instanceof ArrayNode oldArr && oldArr.size() == childArr.size()) {
                    for (int i = 0; i < childArr.size(); i++) {
                        JsonNode inItem = childArr.get(i);
                        JsonNode oldItem = oldArr.get(i);
                        if (inItem instanceof ObjectNode inObj) {
                            if (oldItem != null && oldItem.isObject()) {
                                mergeObject(oldItem, inObj);
                            } else {
                                dropMasked(inObj);
                            }
                        }
                    }
                } else {
                    childArr.forEach(item -> {
                        if (item instanceof ObjectNode itemObj) {
                            dropMasked(itemObj);
                        }
                    });
                }
            }
        }
    }

    /** 递归移除仍为占位值的敏感字段（没有旧值可回填时，不把 ****** 当真密钥保存） */
    private static void dropMasked(ObjectNode obj) {
        List<String> names = fieldNames(obj);
        for (String name : names) {
            JsonNode value = obj.get(name);
            if (isSecretKey(name) && isPlaceholder(value)) {
                obj.remove(name);
            } else if (value instanceof ObjectNode child) {
                dropMasked(child);
            } else if (value instanceof ArrayNode arr) {
                arr.forEach(item -> {
                    if (item instanceof ObjectNode itemObj) {
                        dropMasked(itemObj);
                    }
                });
            }
        }
    }

    private static boolean isPlaceholder(JsonNode value) {
        return value == null || value.isNull()
                || (value.isTextual() && (value.asText().isBlank() || MASK.equals(value.asText().trim())));
    }

    private static boolean isSecretKey(String key) {
        if (key == null || key.isBlank()) {
            return false;
        }
        String normalized = key.replace("_", "").replace("-", "").toLowerCase(Locale.ROOT);
        if (SECRET_KEYS.contains(normalized)) {
            return true;
        }
        // 兼容 sslPassword / clientSecret / authToken / privateKey 等带前后缀的敏感键名
        return normalized.endsWith("password") || normalized.endsWith("passwd")
                || normalized.endsWith("passphrase") || normalized.endsWith("secret")
                || normalized.endsWith("token") || normalized.endsWith("privatekey")
                || normalized.endsWith("accesskey") || normalized.endsWith("apikey");
    }

    private static List<String> fieldNames(ObjectNode obj) {
        List<String> names = new ArrayList<>();
        obj.fieldNames().forEachRemaining(names::add);
        return names;
    }
}
