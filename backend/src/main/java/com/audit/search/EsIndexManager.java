package com.audit.search;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.elasticsearch.client.Request;
import org.elasticsearch.client.Response;
import org.elasticsearch.client.RestClient;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * 版本B：ES 索引生命周期管理（建索引 + 映射 + 健康自检）。
 *
 * <p>中文分词采用内置 ngram tokenizer（min_gram=1, max_gram=2），配合 standard 分词器，
 * 无需安装 IK 插件即可对中文原文做子串检索，开箱即用、可落地。keyword 字段用 keyword 类型
 * 保证精确过滤与排序。</p>
 *
 * <p>启动时自检：索引不存在则自动创建；ES 不可达时仅告警不阻断启动（检索层会降级）。</p>
 */
@Slf4j
@Component
@ConditionalOnProperty(name = "audit.search.engine", havingValue = "elasticsearch")
@RequiredArgsConstructor
public class EsIndexManager {

    private final RestClient restClient;
    private final SearchProperties props;
    private final ObjectMapper json = new ObjectMapper();

    @PostConstruct
    public void init() {
        try {
            String index = props.getEsIndex();
            Response exists = restClient.performRequest(new Request("HEAD", "/" + index));
            if (exists.getStatusLine().getStatusCode() == 200) {
                log.info("[ES] 索引 {} 已存在，跳过创建", index);
                return;
            }
        } catch (Exception e) {
            // 404 由 RestClient 抛 ResponseException；其它（连接失败）也要尝试建索引，下面统一处理
            log.debug("[ES] 索引探测返回异常，尝试创建: {}", e.getMessage());
        }
        try {
            createIndex();
        } catch (Exception e) {
            log.warn("[ES] 索引创建失败（ES 可能暂不可达），系统将降级为不可用；"
                    + "待 ES 恢复后可调用重建服务: {}", e.getMessage());
        }
    }

    /**
     * 索引 settings + mappings 模板。
     * 中文分词用内置 ngram（1~2 gram），无需 IK 插件即可做中文子串检索；
     * keyword 字段用于精确过滤与排序，text 子字段用于全文匹配。
     */
    private static final String INDEX_TEMPLATE = """
            {
              "settings": {
                "number_of_shards": 1,
                "number_of_replicas": 0,
                "index.max_ngram_diff": 2,
                "analysis": {
                  "analyzer": {
                    "audit_ngram": {
                      "type": "custom",
                      "tokenizer": "audit_ngram_tok",
                      "filter": ["lowercase"]
                    }
                  },
                  "tokenizer": {
                    "audit_ngram_tok": {
                      "type": "ngram",
                      "min_gram": 1,
                      "max_gram": 2,
                      "token_chars": ["letter", "digit"]
                    }
                  }
                }
              },
              "mappings": {
                "properties": {
                  "id": {"type": "long"},
                  "eventId": {"type": "keyword"},
                  "logTime": {"type": "date", "format": "yyyy-MM-dd HH:mm:ss||epoch_millis"},
                  "logType": {"type": "keyword"},
                  "vendor": {"type": "keyword"},
                  "product": {"type": "keyword"},
                  "eventName": {"type": "keyword", "fields": {"text": {"type": "text", "analyzer": "audit_ngram"}}},
                  "eventCategory": {"type": "keyword"},
                  "sourceIp": {"type": "keyword"},
                  "destIp": {"type": "keyword"},
                  "sourcePort": {"type": "integer"},
                  "destPort": {"type": "integer"},
                  "protocol": {"type": "keyword"},
                  "userName": {"type": "keyword"},
                  "hostName": {"type": "keyword"},
                  "threatLevel": {"type": "integer"},
                  "riskScore": {"type": "integer"},
                  "rawMessage": {"type": "text", "analyzer": "audit_ngram", "fields": {"keyword": {"type": "keyword", "ignore_above": 1024}}},
                  "ruleId": {"type": "long"},
                  "ruleName": {"type": "keyword"},
                  "geoCountry": {"type": "keyword"},
                  "geoCity": {"type": "keyword"},
                  "extraJson": {"type": "text", "analyzer": "audit_ngram"},
                  "parseStatus": {"type": "keyword"},
                  "parserName": {"type": "keyword"},
                  "watermark": {"type": "keyword"},
                  "repeatCount": {"type": "integer"},
                  "lastTime": {"type": "date", "format": "yyyy-MM-dd HH:mm:ss||epoch_millis"},
                  "nodeCode": {"type": "keyword"},
                  "createTime": {"type": "date", "format": "yyyy-MM-dd HH:mm:ss||epoch_millis"},
                  "deleted": {"type": "integer"}
                }
              }
            }
            """;

    /** 创建索引与映射（幂等：已存在时忽略 400 resource_already_exists） */
    public void createIndex() throws IOException {
        Request req = new Request("PUT", "/" + props.getEsIndex());
        req.setJsonEntity(INDEX_TEMPLATE);
        try {
            Response resp = restClient.performRequest(req);
            log.info("[ES] 索引 {} 创建成功: {}", props.getEsIndex(), resp.getStatusLine());
        } catch (org.elasticsearch.client.ResponseException re) {
            String body = re.getResponse() == null ? "" : readBody(re.getResponse());
            if (body.contains("resource_already_exists_exception")) {
                log.info("[ES] 索引 {} 已存在（并发创建），忽略", props.getEsIndex());
            } else {
                throw re;
            }
        }
    }

    /** 集群健康：green/yellow 视为可用 */
    public boolean healthy() {
        try {
            Response resp = restClient.performRequest(new Request("GET", "/_cluster/health"));
            String body = readBody(resp);
            @SuppressWarnings("unchecked")
            Map<String, Object> m = json.readValue(body, Map.class);
            Object status = m.get("status");
            return "green".equals(status) || "yellow".equals(status);
        } catch (Exception e) {
            log.debug("[ES] 健康检查失败: {}", e.getMessage());
            return false;
        }
    }

    private String readBody(Response resp) throws IOException {
        return new String(resp.getEntity().getContent().readAllBytes(), StandardCharsets.UTF_8);
    }
}
