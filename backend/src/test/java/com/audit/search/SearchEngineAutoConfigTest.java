package com.audit.search;

import com.audit.mapper.AuditLogMapper;
import com.audit.concurrent.ThreadPoolManager;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * 双版本条件装配测试：验证配置开关 audit.search.engine 精确控制 bean 装配，
 * 版本A绝不加载 ES 客户端，版本B正确装配 ES 引擎与写入器。
 */
class SearchEngineAutoConfigTest {

    /** 用 mock 依赖替代真实 mapper/线程池/ES 客户端，只验证条件装配 */
    @Configuration
    static class StubBeans {
        @Bean
        AuditLogMapper auditLogMapper() {
            return org.mockito.Mockito.mock(AuditLogMapper.class);
        }

        @Bean
        ThreadPoolManager threadPoolManager() {
            return org.mockito.Mockito.mock(ThreadPoolManager.class);
        }

        @Bean
        org.elasticsearch.client.RestClient restClient() {
            return org.mockito.Mockito.mock(org.elasticsearch.client.RestClient.class);
        }

        @Bean
        EsDocumentMapper esDocumentMapper() {
            return new EsDocumentMapper();
        }

        @Bean
        EsIndexManager esIndexManager() {
            return org.mockito.Mockito.mock(EsIndexManager.class);
        }

        @Bean
        com.audit.metrics.SearchMetrics searchMetrics() {
            return new com.audit.metrics.SearchMetrics();
        }
    }

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withUserConfiguration(StubBeans.class, SearchProperties.class,
                    MySqlSearchEngine.class, NoopLogIndexWriter.class,
                    ElasticsearchSearchEngine.class, EsLogIndexWriter.class);

    @Test
    void defaultConfigActivatesMysqlEngineOnly() {
        runner.run(ctx -> {
            assertThat(ctx).hasSingleBean(LogSearchEngine.class);
            assertThat(ctx).hasSingleBean(LogIndexWriter.class);
            assertThat(ctx.getBean(LogSearchEngine.class)).isInstanceOf(MySqlSearchEngine.class);
            assertThat(ctx.getBean(LogIndexWriter.class)).isInstanceOf(NoopLogIndexWriter.class);
            assertThat(ctx).doesNotHaveBean(ElasticsearchSearchEngine.class);
        });
    }

    @Test
    void explicitMysqlActivatesMysqlEngine() {
        runner.withPropertyValues("audit.search.engine=mysql").run(ctx -> {
            assertThat(ctx.getBean(LogSearchEngine.class)).isInstanceOf(MySqlSearchEngine.class);
            assertThat(ctx.getBean(LogIndexWriter.class)).isInstanceOf(NoopLogIndexWriter.class);
        });
    }

    @Test
    void elasticsearchConfigActivatesEsEngine() {
        runner.withPropertyValues("audit.search.engine=elasticsearch").run(ctx -> {
            assertThat(ctx.getBean(LogSearchEngine.class)).isInstanceOf(ElasticsearchSearchEngine.class);
            assertThat(ctx.getBean(LogIndexWriter.class)).isInstanceOf(EsLogIndexWriter.class);
        });
    }
}
