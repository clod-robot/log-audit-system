package com.audit.collector.controller;

import com.audit.collector.core.IngestPipeline;
import com.audit.collector.core.IngestRateLimiter;
import com.audit.collector.core.LogNormalizer;
import com.audit.collector.entity.CollectDatasource;
import com.audit.collector.mapper.CollectDatasourceMapper;
import com.audit.collector.model.NormalizedLogEvent;
import com.audit.common.Result;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * HTTP 推送接入（被动采集）
 * <p>
 * 业务系统/中间件通过 {@code POST /api/ingest/http} 主动推送日志，使用数据源令牌鉴权。
 * 支持 {@code text/plain}（按行拆分）与 {@code application/json}（对象或数组）两种报文；
 * 令牌仅与数据库中 SHA-256 摘要做常量时间比较，明文不落库。
 */
@Slf4j
@Tag(name = "日志接入", description = "HTTP 推送接入通道")
@RestController
@RequestMapping("/ingest")
@RequiredArgsConstructor
public class HttpIngestController {

    /** 单请求最大报文长度（字符），防止大报文拖垮归一化 */
    private static final int MAX_BODY = 2 * 1024 * 1024;
    /** 单请求最大日志条数（可配；超限明确 413，不静默截断） */
    private int maxItems = 2000;
    /** 数据源令牌缓存有效期，避免每条日志查库 */
    private static final long CACHE_TTL_MS = 30_000L;

    private final CollectDatasourceMapper datasourceMapper;
    private final IngestPipeline pipeline;
    private final ObjectMapper objectMapper;
    private final IngestRateLimiter rateLimiter;

    private volatile List<CollectDatasource> httpSources = List.of();
    private volatile long cacheAt = 0L;

    @Value("${audit.ingest.http.max-batch-records:2000}")
    public void setMaxItems(int maxItems) {
        this.maxItems = maxItems > 0 ? maxItems : 2000;
    }

    /** 数据源/令牌变更后立即失效缓存，避免新令牌最长 30 秒内被误判无效 */
    public void invalidateCache() {
        cacheAt = 0L;
    }

    @Operation(summary = "HTTP 推送日志")
    @PostMapping("/http")
    public ResponseEntity<Result<Map<String, Object>>> ingest(
            @RequestHeader(value = "X-Ingest-Token", required = false) String token,
            @RequestBody(required = false) String body,
            HttpServletRequest request) {
        CollectDatasource ds = resolveDatasource(token);
        if (ds == null) {
            return status(401, Result.fail(401, "接入令牌无效或数据源未启用"));
        }
        // V4：按数据源令牌的固定窗口限流，防合法令牌被高频重试/泄露后放大写入
        if (!rateLimiter.tryAcquire("ingest:" + ds.getId())) {
            return status(429, Result.fail(429, "接入请求过于频繁，请稍后再试"));
        }
        if (body == null || body.isBlank()) {
            return status(400, Result.fail(400, "请求体为空"));
        }
        // V5：超长报文直接拒绝，不再截断（截断 JSON 会使解析失败并降级按行入库半截报文）
        if (body.length() > MAX_BODY) {
            return status(413, Result.fail(413, "请求体超过上限：" + MAX_BODY + " 字符"));
        }
        String payload = body;
        String sourceIp = request.getRemoteAddr();
        int accepted = 0;
        String trimmed = payload.trim();
        String contentType = request.getContentType();
        boolean declaredJson = contentType != null
                && contentType.toLowerCase().contains("application/json");

        if (declaredJson || trimmed.startsWith("{") || trimmed.startsWith("[")) {
            // BUG-06：JSON 解析与入库隔离。解析失败必须明确返回 400，绝不回退按行入库半截/非法报文；
            // 入库阶段的异常也不得被误判为解析失败。
            JsonNode root;
            try {
                root = objectMapper.readTree(trimmed);
            } catch (Exception e) {
                log.debug("HTTP 接入 JSON 解析失败: {}", e.getMessage());
                return status(400, Result.fail(400, "JSON 格式非法"));
            }
            if (root == null || root.isNull() || root.isMissingNode()) {
                return status(400, Result.fail(400, "JSON 内容为空"));
            }
            if (root.isArray() && root.size() > maxItems) {
                return status(413, Result.fail(413, "单次推送条数超过上限：" + maxItems));
            }
            if (root.isArray()) {
                for (JsonNode node : root) {
                    if (ingestNode(ds, node, sourceIp)) {
                        accepted++;
                    }
                }
            } else if (ingestNode(ds, root, sourceIp)) {
                accepted = 1;
            }
        } else {
            long lines = payload.lines().filter(l -> !l.isBlank()).count();
            if (lines > maxItems) {
                return status(413, Result.fail(413, "单次推送条数超过上限：" + maxItems));
            }
            accepted = ingestLines(ds, payload, sourceIp);
        }

        Map<String, Object> data = new LinkedHashMap<>();
        data.put("datasourceId", ds.getId());
        data.put("datasource", ds.getSourceName());
        data.put("accepted", accepted);
        data.put("failed", 0);
        return status(200, Result.ok(data));
    }

    private static <T> ResponseEntity<Result<T>> status(int httpStatus, Result<T> body) {
        return ResponseEntity.status(httpStatus).body(body);
    }

    private int ingestLines(CollectDatasource ds, String payload, String sourceIp) {
        int accepted = 0;
        for (String line : payload.split("\\r?\\n")) {
            if (accepted >= maxItems) {
                break;
            }
            if (line == null || line.isBlank()) {
                continue;
            }
            NormalizedLogEvent ev = LogNormalizer.normalize(line, ds, sourceIp);
            if (ev != null) {
                pipeline.ingest(ev, ds.getId());
                accepted++;
            }
        }
        return accepted;
    }

    @SuppressWarnings("unchecked")
    private boolean ingestNode(CollectDatasource ds, JsonNode node, String sourceIp) {
        if (node == null || node.isNull()) {
            return false;
        }
        NormalizedLogEvent ev;
        if (node.isObject()) {
            Map<String, Object> row = objectMapper.convertValue(node, Map.class);
            ev = LogNormalizer.fromMap(row, ds, sourceIp, node.toString());
        } else {
            ev = LogNormalizer.normalize(node.asText(), ds, sourceIp);
        }
        if (ev == null) {
            return false;
        }
        pipeline.ingest(ev, ds.getId());
        return true;
    }

    /** 按令牌摘要定位 HTTP 数据源，缓存 30 秒降低查库压力 */
    private CollectDatasource resolveDatasource(String token) {
        if (token == null || token.isBlank()) {
            return null;
        }
        List<CollectDatasource> sources = currentSources();
        byte[] actual = sha256(token).getBytes(StandardCharsets.US_ASCII);
        for (CollectDatasource ds : sources) {
            String hash = ds.getAccessTokenHash();
            if (hash == null || hash.isBlank()) {
                continue;
            }
            if (MessageDigest.isEqual(hash.getBytes(StandardCharsets.US_ASCII), actual)) {
                return ds;
            }
        }
        return null;
    }

    private List<CollectDatasource> currentSources() {
        // 修复 P0-6：原实现以 cached.isEmpty() 作为"需要重载"的条件，导致查询不到数据源时
        // 每次请求都穿透到数据库（permitAll 接口可被打成查库放大器）。负结果同样按 TTL 缓存。
        if (System.currentTimeMillis() - cacheAt <= CACHE_TTL_MS) {
            return httpSources;
        }
        synchronized (this) {
            if (System.currentTimeMillis() - cacheAt <= CACHE_TTL_MS) {
                // 其他线程已完成刷新，直接复用最新快照，避免返回过期引用
                return httpSources;
            }
            List<CollectDatasource> loaded = datasourceMapper.selectHttpEnabled();
            httpSources = loaded == null ? List.of() : new ArrayList<>(loaded);
            cacheAt = System.currentTimeMillis();
            return httpSources;
        }
    }

    private static String sha256(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(64);
            for (byte x : digest) {
                sb.append(Character.forDigit((x >> 4) & 0xF, 16)).append(Character.forDigit(x & 0xF, 16));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("令牌摘要计算失败", e);
        }
    }
}
