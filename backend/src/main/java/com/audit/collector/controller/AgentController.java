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
 */
@Slf4j
@Tag(name = "Agent 接入", description = "Agent 代理注册、心跳与日志上报")
@RestController
@RequestMapping("/agent")
@RequiredArgsConstructor
public class AgentController {

    /** 单次上报最大条数 */
    private static final int MAX_ITEMS = 2000;
    /** 单次上报最大报文长度 */
    private static final int MAX_BODY = 5 * 1024 * 1024;

    private final AgentService agentService;
    private final ObjectMapper objectMapper;
    private final IngestRateLimiter rateLimiter;

    @Operation(summary = "Agent 注册（返回一次性令牌）")
    @PostMapping("/register")
    public Result<Map<String, Object>> register(@RequestBody Map<String, Object> body, HttpServletRequest request) {
        String agentId = text(body.get("agentId"));
        String agentName = text(body.get("agentName"));
        String hostName = text(body.get("hostName"));
        String os = text(body.get("os"));
        String version = text(body.get("version"));
        String enroll = text(body.get("enrollToken"));
        String hostIp = text(body.get("hostIp"));
        if (hostIp == null) {
            hostIp = request.getRemoteAddr();
        }
        try {
            AgentService.RegisterResult r = agentService.register(agentId, agentName, hostIp, hostName, os, version, enroll);
            Map<String, Object> data = new LinkedHashMap<>();
            data.put("agentId", r.agentId());
            data.put("token", r.token());
            data.put("heartbeatIntervalSec", 30);
            return Result.ok(data);
        } catch (SecurityException e) {
            return Result.fail(403, e.getMessage());
        }
    }

    @Operation(summary = "Agent 心跳")
    @PostMapping("/heartbeat")
    public Result<Void> heartbeat(@RequestHeader(value = "X-Agent-Id", required = false) String agentId,
                                  @RequestHeader(value = "X-Agent-Token", required = false) String token,
                                  HttpServletRequest request) {
        CollectAgent agent = agentService.authenticate(agentId, token);
        if (agent == null) {
            return Result.fail(401, "Agent 未认证");
        }
        agentService.heartbeat(agent, request.getRemoteAddr());
        return Result.ok();
    }

    @Operation(summary = "Agent 批量上报日志")
    @PostMapping("/logs")
    public Result<Map<String, Object>> upload(@RequestHeader(value = "X-Agent-Id", required = false) String agentId,
                                              @RequestHeader(value = "X-Agent-Token", required = false) String token,
                                              @RequestBody(required = false) String body) {
        CollectAgent agent = agentService.authenticate(agentId, token);
        if (agent == null) {
            return Result.fail(401, "Agent 未认证");
        }
        // V4：按 Agent 维度的固定窗口限流
        if (!rateLimiter.tryAcquire("agent:" + agent.getAgentId())) {
            return Result.fail(429, "Agent 上报过于频繁，请稍后再试");
        }
        // V5：超长报文直接拒绝，不再截断（截断 JSON 会降级为按行入库半截报文）
        if (body != null && body.length() > MAX_BODY) {
            return Result.fail(413, "上报内容超过上限：" + MAX_BODY + " 字符");
        }
        List<Object> items = parseItems(body);
        if (items.isEmpty()) {
            return Result.fail(400, "上报内容为空或格式非法");
        }
        int accepted = agentService.upload(agent, items);
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("received", items.size());
        data.put("accepted", accepted);
        return Result.ok(data);
    }

    @Operation(summary = "拉取 Agent 采集配置")
    @GetMapping("/config")
    public Result<Map<String, Object>> config(@RequestHeader(value = "X-Agent-Id", required = false) String agentId,
                                              @RequestHeader(value = "X-Agent-Token", required = false) String token) {
        CollectAgent agent = agentService.authenticate(agentId, token);
        if (agent == null) {
            return Result.fail(401, "Agent 未认证");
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
        return Result.ok(data);
    }

    /** 解析上报体：支持裸数组或 {"logs": [...]}，元素可为字符串或对象 */
    @SuppressWarnings("unchecked")
    private List<Object> parseItems(String body) {
        List<Object> items = new ArrayList<>();
        if (body == null || body.isBlank()) {
            return items;
        }
        String payload = body;
        try {
            JsonNode root = objectMapper.readTree(payload);
            JsonNode array = root.isArray() ? root : root.path("logs");
            if (array != null && array.isArray()) {
                for (JsonNode node : array) {
                    if (items.size() >= MAX_ITEMS) {
                        break;
                    }
                    items.add(node.isObject() ? objectMapper.convertValue(node, Map.class) : node.asText());
                }
            } else if (root.isObject()) {
                items.add(objectMapper.convertValue(root, Map.class));
            } else if (root.isTextual()) {
                items.add(root.asText());
            }
        } catch (Exception e) {
            // 非 JSON：按行拆分纯文本日志
            for (String line : payload.split("\\r?\\n")) {
                if (items.size() >= MAX_ITEMS) {
                    break;
                }
                if (line != null && !line.isBlank()) {
                    items.add(line);
                }
            }
        }
        return items;
    }

    private static String text(Object o) {
        if (o == null) {
            return null;
        }
        String s = String.valueOf(o).trim();
        return s.isEmpty() ? null : s;
    }
}
