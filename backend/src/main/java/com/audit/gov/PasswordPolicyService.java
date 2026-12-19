package com.audit.gov;

import com.audit.entity.SysConfig;
import com.audit.mapper.SysConfigMapper;
import com.audit.mybatis.IdGen;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

/**
 * 密码策略（安全管理员 SEC_ADMIN 职责）：最小长度、字符复杂度。
 *
 * <p>策略持久化在 sys_config（key = security.password.policy，JSON），
 * 缓存 30 秒；修改立即失效缓存。创建/重置密码时强制校验。</p>
 */
@Slf4j
@Service
public class PasswordPolicyService {

    public static final String CONFIG_KEY = "security.password.policy";

    /** 默认策略：最小 10 位，含大小写+数字+特殊字符；90 天过期；不得复用最近 5 次密码（等保三级） */
    private static final Map<String, Object> DEFAULTS = new LinkedHashMap<>();

    static {
        DEFAULTS.put("minLength", 10);
        DEFAULTS.put("requireLowercase", true);
        DEFAULTS.put("requireUppercase", true);
        DEFAULTS.put("requireDigit", true);
        DEFAULTS.put("requireSpecial", true);
        DEFAULTS.put("expireDays", 90);
        DEFAULTS.put("historyCount", 5);
    }

    private final SysConfigMapper configMapper;
    private final ObjectMapper objectMapper;
    private final AtomicReference<Map<String, Object>> cache = new AtomicReference<>(null);
    private volatile long cacheAt = 0L;
    private static final long CACHE_TTL = 30_000L;

    public PasswordPolicyService(SysConfigMapper configMapper, ObjectMapper objectMapper) {
        this.configMapper = configMapper;
        this.objectMapper = objectMapper;
    }

    /** 当前生效策略（合并默认值） */
    public Map<String, Object> current() {
        Map<String, Object> c = cache.get();
        long now = System.currentTimeMillis();
        if (c != null && now - cacheAt < CACHE_TTL) {
            return c;
        }
        Map<String, Object> merged = new LinkedHashMap<>(DEFAULTS);
        try {
            SysConfig row = configMapper.selectByKey(CONFIG_KEY);
            if (row != null && row.getConfigValue() != null) {
                JsonNode node = objectMapper.readTree(row.getConfigValue());
                node.fieldNames().forEachRemaining(k -> {
                    JsonNode v = node.get(k);
                    if (v == null || v.isNull()) {
                        return;
                    }
                    if (v.isNumber()) {
                        merged.put(k, v.asInt());
                    } else if (v.isBoolean()) {
                        merged.put(k, v.asBoolean());
                    } else {
                        merged.put(k, v.asText());
                    }
                });
            }
        } catch (Exception e) {
            log.debug("密码策略读取失败，使用默认: {}", e.getMessage());
        }
        cache.set(merged);
        cacheAt = now;
        return merged;
    }

    /**
     * 校验密码是否符合策略；不合规返回错误描述，合规返回 null。
     */
    public String validate(String password) {
        if (password == null || password.isBlank()) {
            return "密码不能为空";
        }
        Map<String, Object> policy = current();
        int min = intOf(policy.get("minLength"), 8);
        if (password.length() < min) {
            return "密码长度不得少于 " + min + " 位";
        }
        if (boolOf(policy.get("requireLowercase")) && password.chars().noneMatch(Character::isLowerCase)) {
            return "密码必须包含小写字母";
        }
        if (boolOf(policy.get("requireUppercase")) && password.chars().noneMatch(Character::isUpperCase)) {
            return "密码必须包含大写字母";
        }
        if (boolOf(policy.get("requireDigit")) && password.chars().noneMatch(Character::isDigit)) {
            return "密码必须包含数字";
        }
        if (boolOf(policy.get("requireSpecial"))
                && password.chars().noneMatch(ch -> "!@#$%^&*()-_=+[]{}|;:,.<>?/~".indexOf(ch) >= 0)) {
            return "密码必须包含特殊字符";
        }
        return null;
    }

    /** 密码有效期（天），0 表示不过期 */
    public int expireDays() {
        return intOf(current().get("expireDays"), 90);
    }

    /** 新密码不得与最近 N 次历史密码相同，0 表示不校验 */
    public int historyCount() {
        return intOf(current().get("historyCount"), 5);
    }

    /** 保存策略（SEC_ADMIN / ADMIN）；返回错误描述或 null */
    public String save(Map<String, Object> body, String operator) {
        ObjectNode node = objectMapper.createObjectNode();
        Map<String, Object> merged = new LinkedHashMap<>(current());
        for (String k : DEFAULTS.keySet()) {
            if (body.containsKey(k)) {
                merged.put(k, body.get(k));
            }
            Object v = merged.get(k);
            if (k.equals("minLength")) {
                int min = intOf(v, 10);
                if (min < 8 || min > 64) {
                    return "minLength 仅允许 8-64";
                }
                node.put(k, min);
            } else if (k.equals("expireDays")) {
                int days = intOf(v, 90);
                if (days < 0 || days > 3650) {
                    return "expireDays 仅允许 0-3650（0 表示永不过期）";
                }
                node.put(k, days);
            } else if (k.equals("historyCount")) {
                int count = intOf(v, 5);
                if (count < 0 || count > 24) {
                    return "historyCount 仅允许 0-24（0 表示不校验历史密码）";
                }
                node.put(k, count);
            } else {
                node.put(k, boolOf(v));
            }
        }
        SysConfig exist = configMapper.selectByKey(CONFIG_KEY);
        SysConfig row = exist == null ? new SysConfig() : exist;
        if (exist == null) {
            row.setId(IdGen.nextId());
            row.setConfigKey(CONFIG_KEY);
        }
        row.setConfigValue(node.toString());
        row.setCategory("security");
        row.setDescription("密码策略（三权分立-安全管理员）");
        row.setUpdateBy(operator);
        row.setUpdateTime(LocalDateTime.now());
        if (exist == null) {
            configMapper.insert(row);
        } else {
            configMapper.updateById(row);
        }
        cache.set(null); // 立即失效缓存
        return null;
    }

    private static int intOf(Object v, int def) {
        if (v instanceof Number n) {
            return n.intValue();
        }
        try {
            return Integer.parseInt(String.valueOf(v));
        } catch (Exception e) {
            return def;
        }
    }

    private static boolean boolOf(Object v) {
        if (v instanceof Boolean b) {
            return b;
        }
        return "true".equalsIgnoreCase(String.valueOf(v));
    }
}
