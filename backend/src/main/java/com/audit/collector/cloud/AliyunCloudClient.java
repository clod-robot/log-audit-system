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
import java.util.TreeMap;
import java.util.UUID;

/**
 * 阿里云客户端：RPC 风格 OpenAPI（HMAC-SHA1 签名）、OSS 桶列举（OSS V1 签名）、
 * SLS 日志拉取（LOG 签名）。支持通过 AssumeRole 实现跨账号汇总。
 */
@Slf4j
@Component
public class AliyunCloudClient implements CloudProviderClient {

    private static final ObjectMapper JSON = new ObjectMapper();

    private static final List<String> DEFAULT_REGIONS = List.of(
            "cn-hangzhou", "cn-shanghai", "cn-beijing", "cn-shenzhen", "cn-chengdu",
            "cn-zhangjiakou", "cn-hongkong", "ap-southeast-1", "us-west-1", "eu-central-1");

    @Override
    public String provider() {
        return CloudProductCatalog.ALIYUN;
    }

    @Override
    public CloudAuth resolveAuth(CloudAccount account) {
        String secret = account.getAccessKeySecret();
        if (account.getRoleArn() == null || account.getRoleArn().isBlank()) {
            return new CloudAuth(account.getAccessKeyId(), secret, null, account.getAccountId());
        }
        Map<String, String> p = new LinkedHashMap<>();
        p.put("Action", "AssumeRole");
        p.put("Version", "2015-04-01");
        p.put("RoleArn", account.getRoleArn());
        p.put("RoleSessionName", "audit-collector-" + account.getId());
        p.put("DurationSeconds", String.valueOf(
                account.getStsDuration() == null ? 3600 : Math.max(900, Math.min(account.getStsDuration(), 43200))));
        JsonNode resp = parseJson(rpc("sts.aliyuncs.com", p, account.getAccessKeyId(), secret, null));
        JsonNode cred = resp.path("Credentials");
        if (cred.isMissingNode() || cred.path("AccessKeyId").isMissingNode()) {
            throw new IllegalStateException("AssumeRole 失败，未返回临时凭证");
        }
        return new CloudAuth(cred.path("AccessKeyId").asText(), cred.path("AccessKeySecret").asText(),
                cred.path("SecurityToken").asText(), cred.path("Arn").asText(null));
    }

    @Override
    public List<String> regions(CloudAccount account) {
        return resolveRegions(account, DEFAULT_REGIONS);
    }

    static List<String> resolveRegions(CloudAccount account, List<String> defaults) {
        String scope = account.getRegionScope();
        if (scope == null || scope.isBlank() || "ALL".equalsIgnoreCase(scope)) {
            return defaults;
        }
        List<String> out = new ArrayList<>();
        for (String r : scope.split(",")) {
            if (!r.isBlank()) {
                out.add(r.trim());
            }
        }
        return out.isEmpty() ? defaults : out;
    }

    @Override
    public List<DiscoveredResource> discover(CloudAccount account, CloudAuth auth, String productCode, String region) {
        CloudProductCatalog.Product product = CloudProductCatalog.get(productCode);
        if (product == null) {
            throw new IllegalArgumentException("未知云产品: " + productCode);
        }
        if ("OSS".equals(product.code())) {
            return listBuckets(account, auth, region);
        }
        if ("SLS".equals(product.code())) {
            return listSlProjectsAndStores(account, auth, region);
        }
        CloudProductCatalog.Spec spec = product.specs().get(provider());
        if (spec == null) {
            return List.of();
        }
        String service = CloudProductCatalog.serviceName(spec);
        String host = resolveHost(account, service + "." + region + ".aliyuncs.com");
        Map<String, String> p = new LinkedHashMap<>();
        p.put("Action", spec.action());
        p.put("Version", spec.version());
        String body = rpc(host, p, auth.accessKeyId(), auth.secret(), auth.securityToken());
        return JsonExtract.resources(respRoot(body), spec.idField(), spec.nameField(), region, productCode);
    }

    /** OSS 桶列举：GET /? 使用 OSS V1 签名（Authorization: OSS AK:Base64(HMAC-SHA1)） */
    private List<DiscoveredResource> listBuckets(CloudAccount account, CloudAuth auth, String region) {
        String host = resolveHost(account, "oss-" + region + ".aliyuncs.com");
        String date = CloudHttp.rfc1123();
        String canonical = "/";
        String toSign = "GET\n\n\n" + date + "\n" + canonical;
        String sig = CloudHttp.base64(CloudHttp.hmacSha1((auth.secret() + "&").getBytes(),
                toSign));
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Date", date);
        headers.put("Authorization", "OSS " + auth.accessKeyId() + ":" + sig);
        if (auth.securityToken() != null) {
            headers.put("x-oss-security-token", auth.securityToken());
        }
        String xml = CloudHttp.get("https://" + host + "/", headers);
        List<DiscoveredResource> out = new ArrayList<>();
        for (String bucket : Xml.values(xml, "Bucket")) {
            String name = Xml.first(bucket, "Name");
            if (name == null) {
                continue;
            }
            Map<String, Object> attrs = new LinkedHashMap<>();
            attrs.put("storageClass", Xml.first(bucket, "StorageClass"));
            attrs.put("creationDate", Xml.first(bucket, "CreationDate"));
            attrs.put("region", region);
            out.add(new DiscoveredResource(name, name, region, attrs));
        }
        return out;
    }

    /** SLS：项目 + Logstore 两级发现，产出可实际拉取日志的资源标识 project/logstore */
    private List<DiscoveredResource> listSlProjectsAndStores(CloudAccount account, CloudAuth auth, String region) {
        String host = resolveHost(account, region + ".log.aliyuncs.com");
        Map<String, String> p = new LinkedHashMap<>();
        p.put("Action", "ListProject");
        p.put("Version", "2020-12-30");
        p.put("size", "100");
        String body = rpc(host, p, auth.accessKeyId(), auth.secret(), auth.securityToken());
        List<DiscoveredResource> out = new ArrayList<>();
        JsonNode root = respRoot(body);
        for (JsonNode project : JsonExtract.findObjects(root, "project")) {
            String name = project.path("project").asText(null);
            if (name == null) {
                continue;
            }
            Map<String, String> lp = new LinkedHashMap<>();
            lp.put("Action", "ListLogStores");
            lp.put("Version", "2020-12-30");
            lp.put("Project", name);
            lp.put("size", "100");
            try {
                String stores = rpc(name + "." + host, lp, auth.accessKeyId(), auth.secret(), auth.securityToken());
                for (String store : JsonExtract.stringArray(respRoot(stores), "logstores")) {
                    Map<String, Object> attrs = new LinkedHashMap<>();
                    attrs.put("logProject", name);
                    attrs.put("logStore", store);
                    attrs.put("region", region);
                    out.add(new DiscoveredResource(name + "/" + store, name + "/" + store, region, attrs));
                }
            } catch (Exception e) {
                log.debug("SLS ListLogStores 失败 project={}: {}", name, e.getMessage());
            }
        }
        return out;
    }

    @Override
    public List<Map<String, Object>> pullLogs(CloudAuth auth, JsonNode cfg, long fromMs, long toMs, int limit) {
        String project = DatasourceConfigParser.text(cfg, "project", null);
        String logstore = DatasourceConfigParser.text(cfg, "logstore", null);
        String region = DatasourceConfigParser.text(cfg, "region", null);
        if (project == null || logstore == null || region == null) {
            throw new IllegalArgumentException("SLS 日志拉取需要 project/logstore/region 配置");
        }
        String query = DatasourceConfigParser.text(cfg, "query", "*");
        String host = project + "." + region + ".log.aliyuncs.com";
        String date = CloudHttp.rfc1123();
        String canonicalResource = "/logstores/" + logstore;
        String toSign = "GET\n\n\n" + date + "\n" + canonicalResource;
        String sig = CloudHttp.base64(CloudHttp.hmacSha1((auth.secret() + "&").getBytes(), toSign));
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Date", date);
        headers.put("Authorization", "LOG " + auth.accessKeyId() + ":" + sig);
        headers.put("Accept", "application/json");
        String url = "https://" + host + canonicalResource
                + "?type=log&from=" + (fromMs / 1000) + "&to=" + (toMs / 1000)
                + "&line=" + limit + "&offset=0&query=" + CloudHttp.percentEncode(query);
        String body = CloudHttp.get(url, headers);
        JsonNode root = parseJson(body);
        List<Map<String, Object>> out = new ArrayList<>();
        JsonNode data = root.path("data");
        if (data.isArray()) {
            for (JsonNode row : data) {
                out.add(JsonExtract.toMap(row));
            }
        }
        return out;
    }

    // ---------------- 内部工具 ----------------

    /** 阿里云 RPC GET 调用 */
    private String rpc(String host, Map<String, String> bizParams, String ak, String secret, String token) {
        Map<String, String> p = new TreeMap<>(bizParams);
        p.put("Format", "JSON");
        p.put("AccessKeyId", ak);
        p.put("SignatureMethod", "HMAC-SHA1");
        p.put("SignatureVersion", "1.0");
        p.put("SignatureNonce", UUID.randomUUID().toString());
        p.put("Timestamp", CloudHttp.aliyunTimestamp());
        if (token != null && !token.isBlank()) {
            p.put("SecurityToken", token);
        }
        StringBuilder canonical = new StringBuilder();
        for (Map.Entry<String, String> e : p.entrySet()) {
            if (canonical.length() > 0) {
                canonical.append('&');
            }
            canonical.append(CloudHttp.percentEncode(e.getKey())).append('=')
                    .append(CloudHttp.percentEncode(e.getValue()));
        }
        String stringToSign = "GET&%2F&" + CloudHttp.percentEncode(canonical.toString());
        String sig = CloudHttp.base64(CloudHttp.hmacSha1((secret + "&").getBytes(), stringToSign));
        String url = "https://" + host + "/?" + canonical + "&Signature=" + CloudHttp.percentEncode(sig);
        return CloudHttp.get(url, Map.of("Accept", "application/json"));
    }

    private String resolveHost(CloudAccount account, String fallback) {
        String ep = account.getEndpoint();
        if (ep == null || ep.isBlank()) {
            return fallback;
        }
        return ep.replace("https://", "").replace("http://", "").trim();
    }

    static JsonNode respRoot(String body) {
        try {
            JsonNode root = JSON.readTree(body);
            if (root.isObject() && root.size() == 1) {
                return root.elements().next();
            }
            return root;
        } catch (Exception e) {
            throw new IllegalStateException("云 API 响应解析失败: " + e.getMessage());
        }
    }

    private static JsonNode parseJson(String body) {
        try {
            return JSON.readTree(body);
        } catch (Exception e) {
            throw new IllegalStateException("云 API 响应解析失败: " + e.getMessage());
        }
    }

    /** 极简 XML 取值工具（仅用于 OSS 列举结果的标签提取，不加载外部实体） */
    static final class Xml {
        private Xml() {
        }

        static List<String> values(String xml, String tag) {
            List<String> out = new ArrayList<>();
            String open = "<" + tag + ">";
            String close = "</" + tag + ">";
            int i = 0;
            while (true) {
                int s = xml.indexOf(open, i);
                if (s < 0) {
                    break;
                }
                int e = xml.indexOf(close, s);
                if (e < 0) {
                    break;
                }
                out.add(xml.substring(s + open.length(), e));
                i = e + close.length();
            }
            return out;
        }

        static String first(String xml, String tag) {
            List<String> v = values(xml, tag);
            return v.isEmpty() ? null : v.get(0);
        }
    }
}
