package com.audit.collector.controller;

import com.audit.collector.agent.AgentService;
import com.audit.collector.core.IngestRateLimiter;
import com.audit.collector.entity.CollectAgent;
import com.audit.common.Result;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Agent 代理采集接入（客户端侧）
 * <p>
 * 内网主机/数据库/中间件无法被动接收日志时，由 Agent 主动注册、心跳并批量上报。
 * 所有接口使用 {@code X-Agent-Id} + {@code X-Agent-Token} 鉴权（注册除外）。
 * BUG-13：鉴权失败/限流/超限等使用真实 HTTP 状态码（401/403/429/413/400）。
 */
@Slf4j
@Tag(name = "Agent 接入", description = "Agent 代理注册、心跳与日志上报")
@RestController
@RequestMapping("/agent")
@RequiredArgsConstructor
public class AgentController {

    /** 单次上报最大条数（超限明确 413，不静默截断） */
    public static final int MAX_ITEMS = 2000;
    /** 单次上报最大报文长度 */
    private static final int MAX_BODY = 5 * 1024 * 1024;

    private final AgentService agentService;
    private final ObjectMapper objectMapper;
    private final IngestRateLimiter rateLimiter;

    @Operation(summary = "Agent 注册（返回一次性令牌）")
    @PostMapping("/register")
    public ResponseEntity<Result<Map<String, Object>>> register(
            @RequestBody(required = false) Map<String, Object> body, HttpServletRequest request) {
        // SEC-05/BUG-07：注册接口按来源 IP 限流，防批量刷注册
        String remoteIp = request.getRemoteAddr();
        if (!rateLimiter.tryAcquire("agent-register:" + remoteIp)) {
            return status(429, Result.fail(429, "注册请求过于频繁，请稍后再试"));
        }
        if (body == null) {
            return status(400, Result.fail(400, "请求体为空"));
        }
        String agentId = text(body.get("agentId"));
        String agentName = text(body.get("agentName"));
        String hostName = text(body.get("hostName"));
        String os = text(body.get("os"));
        String version = text(body.get("version"));
        String enroll = text(body.get("enrollToken"));
        String hostIp = text(body.get("hostIp"));
        if (hostIp == null) {
            hostIp = remoteIp;
        }
        try {
            AgentService.RegisterResult r = agentService.register(agentId, agentName, hostIp, hostName, os, version, enroll);
            Map<String, Object> data = new LinkedHashMap<>();
            data.put("agentId", r.agentId());
            data.put("token", r.token());
            data.put("heartbeatIntervalSec", 30);
            return status(200, Result.ok(data));
        } catch (SecurityException e) {
            return status(403, Result.fail(403, e.getMessage()));
        }
    }

    @Operation(summary = "Agent 心跳")
    @PostMapping("/heartbeat")
    public ResponseEntity<Result<Void>> heartbeat(
            @RequestHeader(value = "X-Agent-Id", required = false) String agentId,
            @RequestHeader(value = "X-Agent-Token", required = false) String token,
            HttpServletRequest request) {
        CollectAgent agent = agentService.authenticate(agentId, token);
        if (agent == null) {
            return status(401, Result.fail(401, "Agent 未认证"));
        }
        agentService.heartbeat(agent, request.getRemoteAddr());
        return status(200, Result.ok());
    }

    @Operation(summary = "Agent 批量上报日志")
    @PostMapping("/logs")
    public ResponseEntity<Result<Map<String, Object>>> upload(
            @RequestHeader(value = "X-Agent-Id", required = false) String agentId,
            @RequestHeader(value = "X-Agent-Token", required = false) String token,
            @RequestBody(required = false) String body) {
        CollectAgent agent = agentService.authenticate(agentId, token);
        if (agent == null) {
            return status(401, Result.fail(401, "Agent 未认证"));
        }
        // V4：按 Agent 维度的固定窗口限流
        if (!rateLimiter.tryAcquire("agent:" + agent.getAgentId())) {
            return status(429, Result.fail(429, "Agent 上报过于频繁，请稍后再试"));
        }
        // V5：超长报文直接拒绝，不再截断（截断 JSON 会降级为按行入库半截报文）
        if (body != null && body.length() > MAX_BODY) {
            return status(413, Result.fail(413, "上报内容超过上限：" + MAX_BODY + " 字符"));
        }
        Parsed parsed = parseItems(body);
        if (parsed.overflow()) {
            return status(413, Result.fail(413, "单次上报条数超过上限：" + MAX_ITEMS));
        }
        if (parsed.items().isEmpty()) {
            return status(400, Result.fail(400, "上报内容为空或格式非法"));
        }
        int accepted = agentService.upload(agent, parsed.items());
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("received", parsed.items().size());
        data.put("accepted", accepted);
        data.put("rejected", Math.max(0, parsed.items().size() - accepted));
        return status(200, Result.ok(data));
    }

    @Operation(summary = "拉取 Agent 采集配置")
    @GetMapping("/config")
    public ResponseEntity<Result<Map<String, Object>>> config(
            @RequestHeader(value = "X-Agent-Id", required = false) String agentId,
            @RequestHeader(value = "X-Agent-Token", required = false) String token) {
        CollectAgent agent = agentService.authenticate(agentId, token);
        if (agent == null) {
            return status(401, Result.fail(401, "Agent 未认证"));
        }
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("agentId", agent.getAgentId());
        data.put("agentName", agent.getAgentName());
        String json = agent.getConfigJson();
        if (json != null && !json.isBlank()) {
            try {
                data.put("config", objectMapper.readValue(json, Map.class));
            } catch (Exception e) {
                data.put("config", Map.of());
            }
        } else {
            data.put("config", Map.of());
        }
        return status(200, Result.ok(data));
    }

    private static <T> ResponseEntity<Result<T>> status(int httpStatus, Result<T> body) {
        return ResponseEntity.status(httpStatus).body(body);
    }

    private record Parsed(List<Object> items, boolean overflow) {
    }

    /** 解析上报体：支持裸数组或 {"logs": [...]}，元素可为字符串或对象；超限返回 overflow=true 而非截断 */
    @SuppressWarnings("unchecked")
    private Parsed parseItems(String body) {
        List<Object> items = new ArrayList<>();
        if (body == null || body.isBlank()) {
            return new Parsed(items, false);
        }
        String payload = body;
        try {
            JsonNode root = objectMapper.readTree(payload);
            JsonNode array = root.isArray() ? root : root.path("logs");
            if (array != null && array.isArray()) {
                if (array.size() > MAX_ITEMS) {
                    return new Parsed(List.of(), true);
                }
                for (JsonNode node : array) {
                    items.add(node.isObject() ? objectMapper.convertValue(node, Map.class) : node.asText());
                }
            } else if (root.isObject()) {
                items.add(objectMapper.convertValue(root, Map.class));
            } else if (root.isTextual()) {
                items.add(root.asText());
            }
        } catch (Exception e) {
            // 非 JSON：按行拆分纯文本日志；先整体计数，超限明确拒绝而非静默截断
            String[] lines = payload.split("\\r?\\n");
            int nonBlank = 0;
            for (String line : lines) {
                if (line != null && !line.isBlank()) nonBlank++;
            }
            if (nonBlank > MAX_ITEMS) {
                return new Parsed(List.of(), true);
            }
            for (String line : lines) {
                if (line != null && !line.isBlank()) {
                    items.add(line);
                }
            }
        }
        return new Parsed(items, false);
    }

    private static String text(Object o) {
        if (o == null) {
            return null;
        }
        String s = String.valueOf(o).trim();
        return s.isEmpty() ? null : s;
    }
}
