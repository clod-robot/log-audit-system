package com.audit.config;

import com.audit.mybatis.AuditFillInterceptor;
import org.apache.ibatis.session.Configuration;
import org.mybatis.spring.annotation.MapperScan;
import org.mybatis.spring.boot.autoconfigure.ConfigurationCustomizer;
import org.springframework.context.annotation.Bean;

/**
 * MyBatis 配置：Mapper 扫描 + 公共字段填充插件。
 *
 * <p>项目已完全移除 MyBatis-Plus，所有 SQL 均写在 resources/mapper/*.xml。
 */
@org.springframework.context.annotation.Configuration
@MapperScan({"com.audit.mapper", "com.audit.collector.mapper", "com.audit.analyze.situation"})
public class MybatisConfig {

    /** 注册实体公共字段填充插件（主键/创建时间/更新时间/逻辑删除标记） */
    @Bean
    public ConfigurationCustomizer auditFillCustomizer() {
        return (Configuration configuration) -> configuration.addInterceptor(new AuditFillInterceptor());
    }
}
