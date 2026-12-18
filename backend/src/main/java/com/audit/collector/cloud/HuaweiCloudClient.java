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
 * 华为云客户端：AK/SK V11 签名（SDK-HMAC-SHA256）。
 * 华为云资源路径依赖 projectId，跨账号汇总时可为被委托账号单独建账号条目。
 */
@Slf4j
@Component
public class HuaweiCloudClient implements CloudProviderClient {

    private static final ObjectMapper JSON = new ObjectMapper();

    private static final List<String> DEFAULT_REGIONS = List.of(
            "cn-north-4", "cn-north-1", "cn-east-3", "cn-east-2", "cn-south-1",
            "cn-southwest-2", "ap-southeast-1");

    @Override
    public String provider() {
        return CloudProductCatalog.HUAWEI;
    }

    @Override
    public CloudAuth resolveAuth(CloudAccount account) {
        if (account.getRoleArn() != null && !account.getRoleArn().isBlank()) {
            log.warn("华为云账号[{}] 配置了委托 ARN，当前按独立 AK/SK 采集；如需跨账号请为被委托账号单独建账号",
                    account.getAccountName());
        }
        return new CloudAuth(account.getAccessKeyId(), account.getAccessKeySecret(), null, account.getAccountId());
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
        CloudProductCatalog.Spec spec = product.specs().get(provider());
        if (spec == null) {
            return List.of();
        }
        String projectId = account.getAccountId();
        if (projectId == null || projectId.isBlank()) {
            throw new IllegalStateException("华为云账号需填写 projectId（账号ID 字段）");
        }
        String service = CloudProductCatalog.serviceName(spec);
        String host = resolveHost(account, service + "." + region + ".myhuaweicloud.com");
        String path = "/" + spec.version() + "/" + projectId + "/" + spec.action();
        String body = request("GET", host, path, "", null, auth.accessKeyId(), auth.secret());
        JsonNode root = parse(body);
        return JsonExtract.resources(root, spec.idField(), spec.nameField(), region, productCode);
    }

    @Override
    public List<Map<String, Object>> pullLogs(CloudAuth auth, JsonNode cfg, long fromMs, long toMs, int limit) {
        String region = DatasourceConfigParser.text(cfg, "region", null);
        String projectId = DatasourceConfigParser.text(cfg, "projectId", auth.accountId());
        String groupId = DatasourceConfigParser.text(cfg, "groupId", null);
        String streamId = DatasourceConfigParser.text(cfg, "streamId", null);
        if (region == null || projectId == null || groupId == null || streamId == null) {
            throw new IllegalArgumentException("LTS 日志拉取需要 region/projectId/groupId/streamId 配置");
        }
        String host = resolveHost(null, "lts." + region + ".myhuaweicloud.com");
        String path = "/v2/" + projectId + "/groups/" + groupId + "/streams/" + streamId + "/logs";
        Map<String, Object> req = new LinkedHashMap<>();
        req.put("start_time", String.valueOf(fromMs));
        req.put("end_time", String.valueOf(toMs));
        req.put("keywords", DatasourceConfigParser.text(cfg, "query", ""));
        req.put("limit", limit);
        req.put("is_desc", false);
        String body = toJson(req);
        String resp = request("POST", host, path, "", body, auth.accessKeyId(), auth.secret());
        JsonNode root = parse(resp);
        List<Map<String, Object>> out = new ArrayList<>();
        JsonNode logs = root.path("logs");
        if (logs.isArray()) {
            for (JsonNode row : logs) {
                out.add(JsonExtract.toMap(row));
            }
        } else {
            for (JsonNode row : JsonExtract.findObjects(root, "content")) {
                out.add(JsonExtract.toMap(row));
            }
        }
        return out;
    }

    /** AK/SK V11 签名请求 */
    private String request(String method, String host, String path, String query, String body,
                           String ak, String secret) {
        String sdkDate = CloudHttp.sdkDate();
        String payloadHash = CloudHttp.sha256Hex(body == null ? "" : body);
        String canonicalHeaders = "host:" + host + "\nx-sdk-date:" + sdkDate + "\n";
        String canonicalRequest = method + "\n" + path + "\n" + (query == null ? "" : query) + "\n"
                + canonicalHeaders + "\nhost;x-sdk-date\n" + payloadHash;
        String stringToSign = "SDK-HMAC-SHA256\n" + sdkDate + "\n" + CloudHttp.sha256Hex(canonicalRequest);
        String signature = CloudHttp.hex(CloudHttp.hmacSha256(secret.getBytes(), stringToSign));
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Host", host);
        headers.put("X-Sdk-Date", sdkDate);
        headers.put("Authorization", "SDK-HMAC-SHA256 Access=" + ak + ", SignedHeaders=host;x-sdk-date, Signature="
                + signature);
        headers.put("Content-Type", "application/json;charset=utf8");
        String url = "https://" + host + path + (query == null || query.isBlank() ? "" : "?" + query);
        return "POST".equals(method) ? CloudHttp.post(url, body, headers) : CloudHttp.get(url, headers);
    }

    private String resolveHost(CloudAccount account, String fallback) {
        String ep = account == null ? null : account.getEndpoint();
        if (ep == null || ep.isBlank()) {
            return fallback;
        }
        return ep.replace("https://", "").replace("http://", "").trim();
    }

    private static JsonNode parse(String body) {
        try {
            return JSON.readTree(body);
        } catch (Exception e) {
            throw new IllegalStateException("华为云响应解析失败: " + e.getMessage());
        }
    }

    private static String toJson(Map<String, Object> map) {
        try {
            return JSON.writeValueAsString(map);
        } catch (Exception e) {
            throw new IllegalStateException("请求序列化失败", e);
        }
    }
}
