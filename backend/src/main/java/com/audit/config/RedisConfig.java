package com.audit.config;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.serializer.GenericJackson2JsonRedisSerializer;
import org.springframework.data.redis.serializer.StringRedisSerializer;

/**
 * Redis 序列化配置。
 * 规则引擎注入 RedisTemplate&lt;String, Object&gt;，Spring Boot 默认只提供
 * RedisTemplate&lt;Object, Object&gt;，这里显式声明所需泛型 Bean。
 *
 * <p>安全：GenericJackson2JsonRedisSerializer 的无参构造器内部会对 EVERYTHING 激活
 * Jackson 默认类型（@class + LaissezFaire 等价策略），一旦 Redis 中出现可被写入的
 * 恶意 JSON，就能实例化任意类形成 gadget chain 反序列化 RCE。这里必须传入显式构造、
 * 未开启 default typing 的 ObjectMapper，彻底关闭多态类型解析。</p>
 */
@Configuration
public class RedisConfig {

    /** 严格 JSON 序列化器：不写类型元数据、不按 @class 实例化任意类 */
    static GenericJackson2JsonRedisSerializer strictValueSerializer() {
        ObjectMapper strictMapper = new ObjectMapper();
        // 不调用 findAndRegisterModules：避免 Scala 等第三方模块接管 Object 反序列化行为
        strictMapper.configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
        // 注意：绝不调用 activateDefaultTyping / enableDefaultTyping
        return new GenericJackson2JsonRedisSerializer(strictMapper);
    }

    @Bean
    public RedisTemplate<String, Object> redisTemplate(RedisConnectionFactory factory) {
        RedisTemplate<String, Object> template = new RedisTemplate<>();
        template.setConnectionFactory(factory);

        StringRedisSerializer stringSer = new StringRedisSerializer();
        GenericJackson2JsonRedisSerializer jsonSer = strictValueSerializer();

        template.setKeySerializer(stringSer);
        template.setHashKeySerializer(stringSer);
        template.setValueSerializer(jsonSer);
        template.setHashValueSerializer(jsonSer);
        template.afterPropertiesSet();
        return template;
    }
}
