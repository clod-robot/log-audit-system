package com.audit.analyze.response;

import com.audit.concurrent.ThreadPoolManager;
import com.audit.entity.*;
import com.audit.mapper.*;
import com.audit.security.OutboundUrlGuard;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PreDestroy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.*;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;

import java.net.HttpURLConnection;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 响应联动编排引擎（SOAR-lite）
 * <p>
 * 告警产生后按【等级 + 类型】匹配联动策略，调用防火墙 / EDR / 任意 Webhook 的 HTTP API：
 * - 请求体模板支持 ${sourceIp} 等变量，值经 JSON 转义后注入，防注入
 * - 自动执行可配置延迟与失败重试（1 次），全流程执行留痕
 * - 外部调用 5 秒超时、禁止跟随重定向，仅允许 http/https
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class ResponseOrchestrator {

    private final ResponseRuleMapper ruleMapper;
    private final ResponseActionMapper actionMapper;
    private final ResponseExecutionMapper executionMapper;
    private final AlertEventMapper alertMapper;
    private final ThreadPoolManager poolManager;

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Pattern PLACEHOLDER = Pattern.compile("\\$\\{([A-Za-z][A-Za-z0-9_]*)\\}");
    private static final Set<String> METHODS = Set.of("POST", "PUT");

    /**
     * 延迟调度器（修复 P1-10）：原实现用 Thread.sleep 占用 alertPool 线程，
     * 延迟动作一多就会挤占规则评估/通知，且线程池 AbortPolicy 会连带丢弃任务。
     * 改为定时器到点后再投递到 alertPool 执行。
     */
    private final ScheduledExecutorService delayScheduler = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "response-delay");
        t.setDaemon(true);
        return t;
    });

    @PreDestroy
    public void shutdown() {
        delayScheduler.shutdownNow();
    }

    /** 告警落库后的自动联动入口（由 AlertServiceImpl 调用） */
    public void onAlert(AlertEvent alert) {
        if (alert == null) return;
        try {
            List<ResponseRule> rules = ruleMapper.selectAutoEnabled();
            // 修复 P1-10：先汇总所有命中策略的动作 id，一次 selectBatchIds 取回，
            // 原实现按“规则 × 动作”逐个 selectById，命中越多查库越多。
            Set<Long> actionIds = new LinkedHashSet<>();
            List<ResponseRule> matched = new ArrayList<>();
            for (ResponseRule rule : rules) {
                if (rule.getMinLevel() != null && (alert.getThreatLevel() == null || alert.getThreatLevel() < rule.getMinLevel())) continue;
                if (!matchType(rule.getAlertType(), alert.getAlertType())) continue;
                matched.add(rule);
                actionIds.addAll(splitIds(rule.getActionIds()));
            }
            if (matched.isEmpty() || actionIds.isEmpty()) {
                return;
            }
            Map<Long, ResponseAction> actionMap = new HashMap<>();
            for (ResponseAction a : actionMapper.selectBatchIds(actionIds)) {
                actionMap.put(a.getId(), a);
            }
            for (ResponseRule rule : matched) {
                int delay = Math.max(0, Math.min(60, rule.getDelaySeconds() == null ? 0 : rule.getDelaySeconds()));
                for (Long id : splitIds(rule.getActionIds())) {
                    ResponseAction target = actionMap.get(id);
                    if (target == null || !Integer.valueOf(1).equals(target.getEnabled())) continue;
                    if (delay <= 0) {
                        submit(() -> execute(alert, target, "AUTO", true));
                    } else {
                        // 延迟执行不再 sleep 占线程：到点后再投递 alertPool
                        try {
                            delayScheduler.schedule(() -> submit(() -> execute(alert, target, "AUTO", true)),
                                    delay, TimeUnit.SECONDS);
                        } catch (Exception e) {
                            log.debug("响应联动延迟任务调度失败: {}", e.getMessage());
                        }
                    }
                }
            }
        } catch (Exception e) {
            log.warn("响应联动匹配异常: {}", e.getMessage());
        }
    }

    /** 手动触发联动（异步执行，避免 HTTP 线程被外部网络调用阻塞） */
    public void executeAsync(Long alertId, Long actionId) {
        AlertEvent alert = alertMapper.selectById(alertId);
        if (alert == null) throw new IllegalArgumentException("告警不存在");
        ResponseAction action = actionMapper.selectById(actionId);
        if (action == null) throw new IllegalArgumentException("动作不存在");
        submit(() -> execute(alert, action, "MANUAL", false));
    }

    /** 动作连通性测试（合成示例告警） */
    public ResponseExecution test(Long actionId) {
        ResponseAction action = actionMapper.selectById(actionId);
        if (action == null) throw new IllegalArgumentException("动作不存在");
        AlertEvent demo = new AlertEvent();
        demo.setEventId("TEST-" + System.currentTimeMillis());
        demo.setAlertTitle("【联动测试】API 连通性验证");
        demo.setAlertType("测试事件");
        demo.setThreatLevel(3);
        demo.setRiskScore(60);
        demo.setSourceIp("127.0.0.1");
        demo.setDestIp("127.0.0.1");
        demo.setUserName("tester");
        demo.setAssetName("test-host");
        demo.setEventTime(LocalDateTime.now());
        return execute(demo, action, "TEST", false);
    }

    /** 执行单个动作并留痕 */
    private ResponseExecution execute(AlertEvent alert, ResponseAction action, String trigger, boolean retry) {
        String url = action.getUrl();
        String method = action.getMethod() == null ? "POST" : action.getMethod().toUpperCase();
        ResponseExecution exec = new ResponseExecution();
        exec.setAlertId(alert.getId());
        exec.setActionId(action.getId());
        exec.setActionName(action.getActionName());
        exec.setTriggerType(trigger);
        exec.setStatus(0);
        if (url == null || !url.matches("https?://.*") || !METHODS.contains(method)) {
            exec.setErrorMsg("动作 URL 或方法非法（仅允许 http/https + POST/PUT）");
            executionMapper.insert(exec);
            return exec;
        }
        try {
            // 防 SSRF：联动地址不得指向本机/链路本地/云元数据
            OutboundUrlGuard.assertAllowed(url);
        } catch (IllegalArgumentException e) {
            exec.setErrorMsg(e.getMessage());
            executionMapper.insert(exec);
            return exec;
        }
        String body = render(action.getBodyTemplate(), alert);
        exec.setRequestBody(body.length() > 4000 ? body.substring(0, 4000) : body);
        Exception lastError = null;
        int attempts = retry ? 2 : 1;
        long start = System.currentTimeMillis();
        for (int i = 0; i < attempts; i++) {
            try {
                RestTemplate rest = new RestTemplate();
                NoRedirectFactory factory = new NoRedirectFactory();
                int timeout = action.getTimeoutMs() == null ? 5000 : Math.max(500, Math.min(30000, action.getTimeoutMs()));
                factory.setConnectTimeout(timeout);
                factory.setReadTimeout(timeout);
                rest.setRequestFactory(factory);
                HttpHeaders headers = new HttpHeaders();
                headers.setContentType(MediaType.APPLICATION_JSON);
                Map<String, Object> customHeaders = parseMap(action.getHeadersJson());
                for (Map.Entry<String, Object> e : customHeaders.entrySet()) {
                    String key = sanitizeHeader(e.getKey());
                    String value = sanitizeHeader(String.valueOf(e.getValue()));
                    if (!key.isBlank()) headers.set(key, value);
                }
                if (action.getAuthToken() != null && !action.getAuthToken().isBlank()) {
                    headers.set(HttpHeaders.AUTHORIZATION, "Bearer " + sanitizeHeader(action.getAuthToken()));
                }
                ResponseEntity<String> resp = rest.exchange(url, HttpMethod.valueOf(method),
                        new HttpEntity<>(body, headers), String.class);
                exec.setHttpCode(resp.getStatusCode().value());
                if (resp.getStatusCode().is2xxSuccessful()) {
                    exec.setStatus(1);
                    exec.setErrorMsg(null);
                    lastError = null;
                    break;
                }
                lastError = new IllegalStateException("HTTP " + resp.getStatusCode());
            } catch (Exception e) {
                lastError = e;
            }
        }
        exec.setDurationMs((int) (System.currentTimeMillis() - start));
        String resp = lastError == null ? "" : String.valueOf(lastError.getMessage());
        exec.setResponseBody(resp.length() > 2000 ? resp.substring(0, 2000) : resp);
        if (lastError != null) exec.setErrorMsg(limit(lastError.getMessage(), 500));
        try {
            executionMapper.insert(exec);
        } catch (Exception e) {
            log.warn("联动执行记录写入失败: {}", e.getMessage());
        }
        if (exec.getStatus() == 1) log.info("响应联动成功: {} -> {} ({}ms)", action.getActionName(), url, exec.getDurationMs());
        else log.warn("响应联动失败: {} -> {}: {}", action.getActionName(), url, exec.getErrorMsg());
        return exec;
    }

    /** 模板变量替换：所有值先做 JSON 字符串转义，防止 payload 注入 */
    private String render(String template, AlertEvent a) {
        if (template == null || template.isBlank()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("eventId", a.getEventId());
            m.put("sourceIp", a.getSourceIp());
            m.put("destIp", a.getDestIp());
            m.put("userName", a.getUserName());
            m.put("threatLevel", a.getThreatLevel());
            m.put("riskScore", a.getRiskScore());
            m.put("alertTitle", a.getAlertTitle());
            m.put("action", "block");
            try { return JSON.writeValueAsString(m); } catch (Exception e) { return "{}"; }
        }
        Map<String, String> vars = new HashMap<>();
        vars.put("eventId", a.getEventId());
        vars.put("sourceIp", a.getSourceIp());
        vars.put("destIp", a.getDestIp());
        vars.put("userName", a.getUserName());
        vars.put("assetName", a.getAssetName());
        vars.put("alertTitle", a.getAlertTitle());
        vars.put("alertType", a.getAlertType());
        vars.put("threatLevel", String.valueOf(a.getThreatLevel()));
        vars.put("riskScore", String.valueOf(a.getRiskScore()));
        vars.put("ruleName", a.getRuleName());
        vars.put("rawMessage", a.getRawMessage());
        vars.put("eventTime", a.getEventTime() == null ? "" : a.getEventTime().toString());
        Matcher m = PLACEHOLDER.matcher(template);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            String value = vars.getOrDefault(m.group(1), "");
            m.appendReplacement(sb, Matcher.quoteReplacement(jsonString(value)));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static String jsonString(String s) {
        if (s == null) return "\"\"";
        try {
            String quoted = JSON.writeValueAsString(s);
            return quoted.substring(1, quoted.length() - 1);
        } catch (Exception e) {
            return s.replace("\\", "\\\\").replace("\"", "\\\"");
        }
    }

    private static class NoRedirectFactory extends org.springframework.http.client.SimpleClientHttpRequestFactory {
        @Override
        protected void prepareConnection(HttpURLConnection connection, String httpMethod) throws java.io.IOException {
            super.prepareConnection(connection, httpMethod);
            connection.setInstanceFollowRedirects(false);
        }
    }

    private void submit(Runnable task) {
        try {
            poolManager.getAlertPool().submit(() -> {
                try { task.run(); } catch (Exception e) { log.debug("响应联动任务异常: {}", e.getMessage()); }
            });
        } catch (Exception e) {
            log.debug("响应联动任务提交失败: {}", e.getMessage());
        }
    }

    private static Map<String, Object> parseMap(String json) {
        if (json == null || json.isBlank()) return Map.of();
        try { return JSON.readValue(json, new TypeReference<Map<String, Object>>() {}); }
        catch (Exception e) { return Map.of(); }
    }

    private static boolean matchType(String ruleTypes, String alertType) {
        if (ruleTypes == null || ruleTypes.isBlank()) return true;
        if (alertType == null) return false;
        for (String t : ruleTypes.split("[,，]")) if (t.trim().equalsIgnoreCase(alertType)) return true;
        return false;
    }

    private static List<Long> splitIds(String s) {
        if (s == null || s.isBlank()) return List.of();
        List<Long> ids = new ArrayList<>();
        for (String p : s.split("[,，]")) {
            try { ids.add(Long.valueOf(p.trim())); } catch (Exception ignored) { }
        }
        return ids;
    }

    private static String sanitizeHeader(String s) {
        String cleaned = s == null ? "" : s.replaceAll("[\\r\\n]", "");
        return cleaned.substring(0, Math.min(512, cleaned.length()));
    }

    private static String limit(String s, int max) {
        if (s == null) return "";
        return s.length() > max ? s.substring(0, max) : s;
    }
}
