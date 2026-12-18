package com.audit.collector.cloud;

import com.audit.collector.core.DatasourceConfigParser;
import com.audit.collector.entity.CloudAccount;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 腾讯云客户端：TC3-HMAC-SHA256 签名；支持 CAM 角色扮演实现跨账号；
 * CLS 日志检索支持按主题增量拉取。
 */
@Slf4j
@Component
public class TencentCloudClient implements CloudProviderClient {

    private static final ObjectMapper JSON = new ObjectMapper();

    private static final List<String> DEFAULT_REGIONS = List.of(
            "ap-guangzhou", "ap-shanghai", "ap-beijing", "ap-chengdu", "ap-chongqing",
            "ap-nanjing", "ap-hongkong", "ap-singapore", "na-siliconvalley", "eu-frankfurt");

    @Override
    public String provider() {
        return CloudProductCatalog.TENCENT;
    }

    @Override
    public CloudAuth resolveAuth(CloudAccount account) {
        if (account.getRoleArn() == null || account.getRoleArn().isBlank()) {
            return new CloudAuth(account.getAccessKeyId(), account.getAccessKeySecret(), null, account.getAccountId());
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("RoleArn", account.getRoleArn());
        body.put("RoleSessionName", "audit-collector-" + account.getId());
        body.put("DurationSeconds", account.getStsDuration() == null ? 3600
                : Math.max(900, Math.min(account.getStsDuration(), 43200)));
        JsonNode resp = call("sts", "sts.tencentcloudapi.com", "2018-08-13",
                "AssumeRole", null, toJson(body), account.getAccessKeyId(),
                account.getAccessKeySecret(), null);
        JsonNode c = resp.path("Credentials");
        if (c.isMissingNode()) {
            throw new IllegalStateException("AssumeRole 失败，未返回临时凭证");
        }
        return new CloudAuth(c.path("TmpSecretId").asText(), c.path("TmpSecretKey").asText(),
                c.path("Token").asText(), account.getAccountId());
    }

    @Override
    public List<String> regions(CloudAccount account) {
        return AliyunCloudClient.resolveRegions(account, DEFAULT_REGIONS);
    }

    @Override
    public List<DiscoveredResource> discover(CloudAccount account, CloudAuth auth, String productCode, String region) {
        CloudProductCatalog.Product product = CloudProductCatalog.get(productCode);
        if (product == null) {
            throw new IllegalArgumentException("未知云产品: " + productCode);
        }
        if ("CLS".equals(product.code())) {
            return listClsTopics(account, auth, region);
        }
        if ("COS".equals(product.code())) {
            throw new IllegalStateException("COS 桶发现需 COS XML 接口；建议在 CLS 中投递 COS 日志后按 CLS 接入");
        }
        CloudProductCatalog.Spec spec = product.specs().get(provider());
        if (spec == null) {
            return List.of();
        }
        String service = CloudProductCatalog.serviceName(spec);
        String host = resolveHost(account, service + ".tencentcloudapi.com");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("Region", region);
        body.put("Limit", 100);
        JsonNode resp = call(service, host, spec.version(), spec.action(), region,
                toJson(body), auth.accessKeyId(), auth.secret(), auth.securityToken());
        JsonNode payload = resp.has("Response") ? resp.path("Response") : resp;
        if (payload.has("Error")) {
            throw new IllegalStateException("腾讯云 API 错误: " + payload.path("Error").path("Message").asText());
        }
        return JsonExtract.resources(payload, spec.idField(), spec.nameField(), region, productCode);
    }

    private List<DiscoveredResource> listClsTopics(CloudAccount account, CloudAuth auth, String region) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("Limit", 50);
        JsonNode resp = call("cls", resolveHost(account, "cls.tencentcloudapi.com"), "2020-10-16",
                "DescribeLogsets", region, toJson(body), auth.accessKeyId(), auth.secret(), auth.securityToken());
        JsonNode payload = resp.has("Response") ? resp.path("Response") : resp;
        List<DiscoveredResource> out = new ArrayList<>();
        for (JsonNode logset : JsonExtract.findObjects(payload, "LogsetId")) {
            String logsetId = logset.path("LogsetId").asText();
            Map<String, Object> tb = new LinkedHashMap<>();
            tb.put("LogsetId", logsetId);
            tb.put("Limit", 50);
            try {
                JsonNode topics = call("cls", resolveHost(account, "cls.tencentcloudapi.com"),
                        "2020-10-16", "DescribeTopics", region, toJson(tb), auth.accessKeyId(), auth.secret(),
                        auth.securityToken());
                JsonNode tp = topics.has("Response") ? topics.path("Response") : topics;
                for (JsonNode topic : JsonExtract.findObjects(tp, "TopicId")) {
                    String topicId = topic.path("TopicId").asText();
                    Map<String, Object> attrs = new LinkedHashMap<>();
                    attrs.put("logsetId", logsetId);
                    attrs.put("topicId", topicId);
                    attrs.put("region", region);
                    out.add(new DiscoveredResource(logsetId + "/" + topicId,
                            logsetId + "/" + topic.path("TopicName").asText(topicId), region, attrs));
                }
            } catch (Exception e) {
                log.debug("CLS 主题列举失败 logset={}: {}", logsetId, e.getMessage());
            }
        }
        return out;
    }

    @Override
    public List<Map<String, Object>> pullLogs(CloudAuth auth, JsonNode cfg, long fromMs, long toMs, int limit) {
        String region = DatasourceConfigParser.text(cfg, "region", null);
        String topicId = DatasourceConfigParser.text(cfg, "topicId", null);
        if (region == null || topicId == null) {
            throw new IllegalArgumentException("CLS 日志拉取需要 region/topicId 配置");
        }
        String query = DatasourceConfigParser.text(cfg, "query", "");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("TopicId", topicId);
        body.put("From", fromMs);
        body.put("To", toMs);
        body.put("Query", query);
        body.put("Limit", limit);
        body.put("Sort", "asc");
        // CLS 检索使用临时凭证时不需要 Region 参数，但网关校验 X-TC-Region
        JsonNode resp = call("cls", "cls.tencentcloudapi.com", "2020-10-16", "SearchLog", region,
                toJson(body), auth.accessKeyId(), auth.secret(), auth.securityToken());
        JsonNode payload = resp.has("Response") ? resp.path("Response") : resp;
        List<Map<String, Object>> out = new ArrayList<>();
        for (JsonNode result : payload.path("Results")) {
            String logJson = result.path("LogJson").asText(null);
            Map<String, Object> row;
            if (logJson != null && logJson.startsWith("{")) {
                try {
                    row = JSON.readValue(logJson, Map.class);
                } catch (Exception e) {
                    row = JsonExtract.toMap(result);
                }
            } else {
                row = JsonExtract.toMap(result);
            }
            row.putIfAbsent("time", result.path("Time").asLong());
            out.add(row);
        }
        return out;
    }

    /** TC3-HMAC-SHA256 签名调用 */
    private JsonNode call(String service, String host, String version, String action,
                          String region, String payload, String ak, String secret, String token) {
        long ts = System.currentTimeMillis() / 1000;
        String date = java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd")
                .format(java.time.LocalDate.now(java.time.ZoneOffset.UTC));
        String contentType = "application/json; charset=utf-8";
        String canonicalHeaders = "content-type:" + contentType + "\nhost:" + host + "\n";
        String signedHeaders = "content-type;host";
        String canonicalRequest = "POST\n/\n\n" + canonicalHeaders + "\n" + signedHeaders + "\n"
                + CloudHttp.sha256Hex(payload);
        String credentialScope = date + "/" + service + "/tc3_request";
        String stringToSign = "TC3-HMAC-SHA256\n" + ts + "\n" + credentialScope + "\n"
                + CloudHttp.sha256Hex(canonicalRequest);
        byte[] kDate = CloudHttp.hmacSha256(("TC3" + secret).getBytes(), date);
        byte[] kService = CloudHttp.hmacSha256(kDate, service);
        byte[] kSigning = CloudHttp.hmacSha256(kService, "tc3_request");
        String signature = CloudHttp.hex(CloudHttp.hmacSha256(kSigning, stringToSign));
        String authorization = "TC3-HMAC-SHA256 Credential=" + ak + "/" + credentialScope
                + ", SignedHeaders=" + signedHeaders + ", Signature=" + signature;
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Authorization", authorization);
        headers.put("Content-Type", contentType);
        headers.put("Host", host);
        headers.put("X-TC-Action", action);
        headers.put("X-TC-Version", version);
        headers.put("X-TC-Timestamp", String.valueOf(ts));
        if (region != null && !region.isBlank()) {
            headers.put("X-TC-Region", region);
        }
        if (token != null && !token.isBlank()) {
            headers.put("X-TC-Token", token);
        }
        String body = CloudHttp.post("https://" + host + "/", payload, headers);
        try {
            return JSON.readTree(body);
        } catch (Exception e) {
            throw new IllegalStateException("腾讯云响应解析失败: " + e.getMessage());
        }
    }

    private String resolveHost(CloudAccount account, String fallback) {
        String ep = account == null ? null : account.getEndpoint();
        if (ep == null || ep.isBlank()) {
            return fallback;
        }
        return ep.replace("https://", "").replace("http://", "").trim();
    }

    private static String toJson(Map<String, Object> map) {
        try {
            return JSON.writeValueAsString(map);
        } catch (Exception e) {
            throw new IllegalStateException("请求序列化失败", e);
        }
    }
}
