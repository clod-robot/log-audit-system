package com.audit.config;

import org.junit.jupiter.api.Test;
import org.springframework.data.redis.serializer.GenericJackson2JsonRedisSerializer;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 回归测试：Redis 值序列化器绝不能开启 Jackson 多态默认类型，
 * 否则 Redis 中恶意 JSON 可借 @class 实例化任意类（反序列化 gadget RCE）。
 */
class RedisConfigSecurityTest {

    @Test
    void serializerDoesNotHonorPolymorphicTypeMetadata() {
        GenericJackson2JsonRedisSerializer serializer = RedisConfig.strictValueSerializer();
        byte[] payload = "{\"@class\":\"java.lang.ProcessBuilder\",\"command\":[\"calc\"]}"
                .getBytes(StandardCharsets.UTF_8);
        Object value = serializer.deserialize(payload);
        assertInstanceOf(Map.class, value);
        assertFalse(value instanceof ProcessBuilder);
    }

    @Test
    void serializerDoesNotWriteTypeMetadataAndRoundTripsPlainJson() {
        GenericJackson2JsonRedisSerializer serializer = RedisConfig.strictValueSerializer();
        byte[] bytes = serializer.serialize(Map.of("k", "v"));
        assertNotNull(bytes);
        String text = new String(bytes, StandardCharsets.UTF_8);
        assertFalse(text.contains("@class"));
        Object back = serializer.deserialize(bytes);
        assertInstanceOf(Map.class, back);
        assertEquals("v", ((Map<?, ?>) back).get("k"));
    }
}
