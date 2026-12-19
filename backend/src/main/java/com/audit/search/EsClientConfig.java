package com.audit.search;

import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.apache.http.HttpHost;
import org.apache.http.auth.AuthScope;
import org.apache.http.auth.UsernamePasswordCredentials;
import org.apache.http.client.CredentialsProvider;
import org.apache.http.client.config.RequestConfig;
import org.apache.http.impl.client.BasicCredentialsProvider;
import org.apache.http.impl.nio.client.HttpAsyncClientBuilder;
import org.elasticsearch.client.RestClient;
import org.elasticsearch.client.RestClientBuilder;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.ArrayList;
import java.util.List;

/**
 * 版本B：Elasticsearch 低层 REST 客户端配置。
 *
 * <p>刻意使用 {@link RestClient}（low-level）而非 high-level client / Spring Data ES：
 * 1) 完全用 Jackson 控制 JSON，避免 elasticsearch-java 的 JSON-P/Jakarta 版本冲突；
 * 2) 只依赖 elasticsearch-rest-client，传递依赖少、离线可构建；
 * 3) 索引/查询 DSL 显式可见，便于审计与排障。</p>
 *
 * <p>仅在 {@code audit.search.engine=elasticsearch} 时生效。</p>
 */
@Slf4j
@Configuration
@ConditionalOnProperty(name = "audit.search.engine", havingValue = "elasticsearch")
public class EsClientConfig {

    private volatile RestClient client;

    @Bean(destroyMethod = "")
    public RestClient elasticsearchRestClient(SearchProperties props) {
        List<HttpHost> hosts = new ArrayList<>();
        for (String raw : props.getEsHosts().split(",")) {
            String h = raw.trim();
            if (h.isEmpty()) {
                continue;
            }
            String scheme = props.getEsScheme();
            int port = 9200;
            int idx = h.lastIndexOf(':');
            if (idx > 0 && h.substring(idx + 1).chars().allMatch(Character::isDigit)) {
                port = Integer.parseInt(h.substring(idx + 1));
                h = h.substring(0, idx);
            }
            hosts.add(new HttpHost(h, port, scheme));
        }
        if (hosts.isEmpty()) {
            hosts.add(new HttpHost("localhost", 9200, props.getEsScheme()));
        }

        RestClientBuilder builder = RestClient.builder(hosts.toArray(new HttpHost[0]));
        builder.setRequestConfigCallback((RequestConfig.Builder cb) -> cb
                .setConnectTimeout(props.getEsTimeoutMs())
                .setSocketTimeout(props.getEsTimeoutMs() * 3));

        // 开启认证时注入凭据（xpack.security）
        if (props.getEsUsername() != null && !props.getEsUsername().isBlank()) {
            final CredentialsProvider cp = new BasicCredentialsProvider();
            cp.setCredentials(AuthScope.ANY,
                    new UsernamePasswordCredentials(props.getEsUsername(), props.getEsPassword()));
            builder.setHttpClientConfigCallback((HttpAsyncClientBuilder cb) ->
                    cb.setDefaultCredentialsProvider(cp));
        }

        this.client = builder.build();
        log.info("Elasticsearch RestClient 初始化完成: hosts={}, index={}, scheme={}",
                props.getEsHosts(), props.getEsIndex(), props.getEsScheme());
        return this.client;
    }

    @PreDestroy
    public void close() {
        if (client != null) {
            try {
                client.close();
            } catch (Exception e) {
                log.warn("关闭 Elasticsearch RestClient 失败: {}", e.getMessage());
            }
        }
    }
}
