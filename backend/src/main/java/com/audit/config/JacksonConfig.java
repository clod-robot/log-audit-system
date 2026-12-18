package com.audit.config;

import com.fasterxml.jackson.databind.ser.std.ToStringSerializer;
import org.springframework.boot.autoconfigure.jackson.Jackson2ObjectMapperBuilderCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * 雪花 ID 精度保护：所有 Long 序列化为 JSON 字符串。
 * <p>
 * 雪花主键（19 位）超过 JavaScript Number.MAX_SAFE_INTEGER（2^53-1），
 * 若按数字输出，前端 JSON.parse 会截断末位，导致编辑/启停/删除操作打到错误 ID。
 * 后端接收 String 类型的 id 时 Jackson 会自动反转为 Long，接口无需改动。
 */
@Configuration
public class JacksonConfig {

    @Bean
    public Jackson2ObjectMapperBuilderCustomizer longIdAsString() {
        return builder -> builder
                .serializerByType(Long.class, ToStringSerializer.instance)
                .serializerByType(Long.TYPE, ToStringSerializer.instance);
    }
}
