package com.audit.collector.cloud;

import com.audit.collector.cloud.CloudProviderClient.CloudAuth;
import com.audit.collector.cloud.CloudProviderClient.DiscoveredResource;
import com.audit.collector.core.DatasourceLifecycleManager;
import com.audit.collector.entity.CollectDatasource;
import com.audit.collector.entity.CollectRule;
import com.audit.collector.entity.CloudAccount;
import com.audit.collector.entity.CloudResource;
import com.audit.collector.mapper.CollectDatasourceMapper;
import com.audit.collector.mapper.CollectRuleMapper;
import com.audit.collector.mapper.CloudResourceMapper;
import com.audit.collector.model.RuleScope;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PreDestroy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

/**
 * 自动化采集编排：
 * 定时按规则发现云上新增实例 → 依据「全部资源/实例过滤/属性过滤」判定是否纳入 →
 * 落库云资源并自动建源，实现“新增实例自动采集、零人工运维”。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CloudDiscoveryService {

    private static final ObjectMapper JSON = new ObjectMapper();

    private final CollectRuleMapper ruleMapper;
    private final CloudResourceMapper resourceMapper;
    private final CollectDatasourceMapper datasourceMapper;
    private final CloudAccountService accountService;
    private final CloudClientFactory clientFactory;
    private final DatasourceLifecycleManager lifecycleManager;

    private final ExecutorService regionPool = Executors.newFixedThreadPool(4, r -> {
        Thread t = new Thread(r, "cloud-discovery-region");
        t.setDaemon(true);
        return t;
    });

    /** 每条规则的执行结果 */
    public record RunResult(int discovered, int matched, int created, int excluded, String message) {
    }

    /** 定时扫描到期规则（默认 30 秒检查一次） */
    @Scheduled(fixedDelay = 30_000L)
    public void scan() {
        // FUN-03 角色矩阵：web 专属（发现规则编排与建源只由主进程执行，避免多进程重复发现）
        if (!com.audit.utils.RoleGuard.isWeb()) return;
        List<CollectRule> rules = ruleMapper.selectEnabled();
        LocalDateTime now = LocalDateTime.now();
        for (CollectRule rule : rules) {
            int interval = rule.getIntervalSec() == null ? 300 : Math.max(60, rule.getIntervalSec());
            if (rule.getLastRunTime() != null && rule.getLastRunTime().plusSeconds(interval).isAfter(now)) {
                continue;
            }
            try {
                runRule(rule.getId());
            } catch (Exception e) {
                log.warn("采集规则[{}]执行失败: {}", rule.getRuleName(), e.getMessage());
            }
        }
    }

    /** 执行单条规则（接口手动触发也走此方法） */
    public RunResult runRule(Long ruleId) {
        CollectRule rule = ruleMapper.selectById(ruleId);
        if (rule == null) {
            throw new IllegalArgumentException("规则不存在");
        }
        CloudAccount account = accountService.loadForUse(rule.getCloudAccountId());
        CloudProviderClient client = clientFactory.require(account.getProvider());
        CloudProductCatalog.Product product = CloudProductCatalog.get(rule.getProductCode());
        if (product == null) {
            throw new IllegalArgumentException("未知云产品: " + rule.getProductCode());
        }
        CloudAuth auth = client.resolveAuth(account);
        List<String> regions = regions(rule, account, client);

        AtomicInteger discovered = new AtomicInteger();
        AtomicInteger matched = new AtomicInteger();
        AtomicInteger created = new AtomicInteger();
        AtomicInteger excluded = new AtomicInteger();
        List<String> errors = Collections.synchronizedList(new ArrayList<>());

        List<CompletableFuture<Void>> futures = new ArrayList<>();
        for (String region : regions) {
            futures.add(CompletableFuture.runAsync(() -> {
                try {
                    List<DiscoveredResource> resources = client.discover(account, auth, product.code(), region);
                    discovered.addAndGet(resources.size());
                    for (DiscoveredResource r : resources) {
                        boolean hit = matches(rule, r);
                        CloudResource saved = upsert(rule, account, region, r, hit);
                        if (!hit) {
                            excluded.incrementAndGet();
                            continue;
                        }
                        matched.incrementAndGet();
                        if (rule.getAutoCreate() == null || rule.getAutoCreate() == 1) {
                            boolean alreadyBound = saved != null && saved.getDatasourceId() != null;
                            CollectDatasource ds = ensureDatasource(rule, account, product, r, saved);
                            if (ds != null && !alreadyBound) {
                                created.incrementAndGet();
                            }
                        }
                    }
                } catch (Exception e) {
                    errors.add(region + ": " + e.getMessage());
                    log.warn("规则[{}]区域 {} 发现失败: {}", rule.getRuleName(), region, e.getMessage());
                }
            }, regionPool));
        }
        try {
            CompletableFuture.allOf(futures.toArray(new CompletableFuture[0])).get(120, TimeUnit.SECONDS);
        } catch (Exception e) {
            errors.add("发现任务超时或中断");
            log.warn("采集规则[{}]发现任务超时: {}", rule.getRuleName(), e.getMessage());
        }

        String message = errors.isEmpty()
                ? "发现 " + discovered.get() + " 个实例，匹配 " + matched.get() + "，新建数据源 " + created.get()
                : "部分区域失败: " + String.join("; ", errors);
        CollectRule update = new CollectRule();
        update.setId(rule.getId());
        update.setLastRunTime(LocalDateTime.now());
        update.setDiscoveredCount(discovered.get());
        update.setLastResult(truncate(message, 480));
        ruleMapper.updateById(update);
        accountService.markStatus(account.getId(), errors.isEmpty(), errors.isEmpty() ? null : String.join("; ", errors));
        log.info("采集规则[{}]执行完成：{}", rule.getRuleName(), message);
        return new RunResult(discovered.get(), matched.get(), created.get(), excluded.get(), message);
    }

    private List<String> regions(CollectRule rule, CloudAccount account, CloudProviderClient client) {
        String scope = rule.getRegionScope();
        if (scope == null || scope.isBlank() || "ALL".equalsIgnoreCase(scope)) {
            return client.regions(account);
        }
        List<String> out = new ArrayList<>();
        for (String r : scope.split(",")) {
            if (!r.isBlank()) {
                out.add(r.trim());
            }
        }
        return out.isEmpty() ? client.regions(account) : out;
    }

    /** 三种匹配模式：全部 / 实例过滤 / 属性过滤 */
    boolean matches(CollectRule rule, DiscoveredResource r) {
        RuleScope scope = RuleScope.of(rule.getScopeType());
        if (scope == RuleScope.ALL) {
            return true;
        }
        if (scope == RuleScope.INSTANCE_FILTER) {
            Set<String> ids = new HashSet<>();
            if (rule.getInstanceIds() != null) {
                for (String s : rule.getInstanceIds().split(",")) {
                    if (!s.isBlank()) {
                        ids.add(s.trim());
                    }
                }
            }
            return ids.contains(r.instanceId());
        }
        // ATTRIBUTE_FILTER
        JsonNode filter = parse(rule.getAttributeFilter());
        if (filter == null || !filter.isObject() || filter.isEmpty()) {
            return false;
        }
        Iterator<Map.Entry<String, JsonNode>> it = filter.fields();
        while (it.hasNext()) {
            Map.Entry<String, JsonNode> e = it.next();
            String expected = e.getValue().asText();
            String actual = attributeOf(r, e.getKey());
            if (actual == null) {
                return false;
            }
            if (expected.startsWith("regex:")) {
                try {
                    if (!Pattern.compile(expected.substring(6)).matcher(actual).matches()) {
                        return false;
                    }
                } catch (Exception ex) {
                    return false;
                }
            } else if (!expected.equalsIgnoreCase(actual)) {
                return false;
            }
        }
        return true;
    }

    private String attributeOf(DiscoveredResource r, String key) {
        return switch (key) {
            case "id", "instanceId" -> r.instanceId();
            case "name", "instanceName" -> r.instanceName();
            case "region" -> r.region();
            default -> {
                Object v = r.attributes() == null ? null : r.attributes().get(key);
                yield v == null ? null : String.valueOf(v);
            }
        };
    }

    private CloudResource upsert(CollectRule rule, CloudAccount account, String region, DiscoveredResource r,
                                 boolean hit) {
        CloudResource existing = resourceMapper.selectByAccountRegionInstance(
                account.getId(), region, r.instanceId());
        CloudResource resource = existing == null ? new CloudResource() : existing;
        resource.setCloudAccountId(account.getId());
        resource.setProvider(account.getProvider());
        resource.setRegion(region);
        resource.setProductCode(rule.getProductCode());
        resource.setInstanceId(r.instanceId());
        resource.setInstanceName(truncate(r.instanceName(), 190));
        resource.setAttributesJson(toJson(r.attributes()));
        resource.setLastSeen(LocalDateTime.now());
        resource.setCollectStatus(hit ? 1 : 2);
        if (existing == null) {
            resourceMapper.insert(resource);
        } else {
            resourceMapper.updateById(resource);
        }
        return resource;
    }

    /** 自动建源（幂等）：已存在则启用并绑定 */
    private CollectDatasource ensureDatasource(CollectRule rule, CloudAccount account,
                                               CloudProductCatalog.Product product, DiscoveredResource r,
                                               CloudResource resource) {
        CollectDatasource existing = datasourceMapper.selectByAccountAndResourceId(
                account.getId(), r.instanceId());
        if (existing != null) {
            if (existing.getEnabled() != null && existing.getEnabled() == 0) {
                CollectDatasource en = new CollectDatasource();
                en.setId(existing.getId());
                en.setEnabled(1);
                datasourceMapper.updateById(en);
                lifecycleManager.startOne(datasourceMapper.selectById(existing.getId()));
            }
            if (resource != null) {
                resource.setDatasourceId(existing.getId());
                resource.setCollectStatus(1);
                resourceMapper.updateById(resource);
            }
            return existing;
        }
        CollectDatasource ds = new CollectDatasource();
        ds.setSourceName(truncate(account.getAccountName() + "-" + product.name() + "-" + r.instanceName(), 120));
        ds.setProtocol(rule.getProtocol() == null || rule.getProtocol().isBlank() ? "CLOUD_LOG" : rule.getProtocol());
        ds.setAssetCategory(product.category());
        ds.setVendor(account.getProvider());
        ds.setProduct(product.code());
        ds.setHost(null);
        ds.setCloudAccountId(account.getId());
        ds.setResourceId(r.instanceId());
        ds.setEnabled(1);
        ds.setHealthStatus(1);
        ds.setConfigJson(toJson(buildLogConfig(account, product, r)));
        ds.setRemark("自动发现建源：" + r.region());
        datasourceMapper.insert(ds);
        if (resource != null) {
            resource.setDatasourceId(ds.getId());
            resource.setCollectStatus(1);
            resourceMapper.updateById(resource);
        }
        lifecycleManager.startOne(ds);
        return ds;
    }

    /** 组装日志拉取参数（各类日志服务字段统一映射） */
    private Map<String, Object> buildLogConfig(CloudAccount account, CloudProductCatalog.Product product,
                                               DiscoveredResource r) {
        Map<String, Object> cfg = new LinkedHashMap<>();
        cfg.put("provider", account.getProvider());
        cfg.put("accountId", account.getId());
        cfg.put("cloudAccountId", account.getId());
        cfg.put("region", r.region());
        cfg.put("productCode", product.code());
        cfg.put("instanceId", r.instanceId());
        cfg.put("projectId", account.getAccountId());
        cfg.put("intervalSec", 60);
        cfg.put("limit", 100);
        Map<String, Object> attrs = r.attributes();
        if (attrs != null) {
            putIfPresent(cfg, attrs, "project", "logProject");
            putIfPresent(cfg, attrs, "logstore", "logStore");
            putIfPresent(cfg, attrs, "logsetId", "logsetId");
            putIfPresent(cfg, attrs, "topicId", "topicId");
            putIfPresent(cfg, attrs, "groupId", "groupId");
            putIfPresent(cfg, attrs, "streamId", "streamId");
        }
        return cfg;
    }

    private static void putIfPresent(Map<String, Object> cfg, Map<String, Object> attrs, String target, String source) {
        Object v = attrs.get(source);
        if (v != null && !String.valueOf(v).isBlank()) {
            cfg.put(target, v);
        }
    }

    private static JsonNode parse(String json) {
        if (json == null || json.isBlank()) {
            return null;
        }
        try {
            return JSON.readTree(json);
        } catch (Exception e) {
            return null;
        }
    }

    private static String toJson(Object o) {
        try {
            return JSON.writeValueAsString(o);
        } catch (Exception e) {
            return "{}";
        }
    }

    private static String truncate(String s, int max) {
        if (s == null) {
            return null;
        }
        return s.length() > max ? s.substring(0, max) : s;
    }

    @PreDestroy
    public void shutdown() {
        regionPool.shutdownNow();
    }
}
