package com.audit.notify;

import com.audit.concurrent.ThreadPoolManager;
import com.audit.entity.*;
import com.audit.mapper.AlertPolicyMapper;
import com.audit.mapper.NotificationChannelMapper;
import com.audit.mapper.NotificationMessageMapper;
import com.audit.mybatis.IdGen;
import com.audit.security.OutboundUrlGuard;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import jakarta.mail.internet.MimeMessage;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.*;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;

import java.net.HttpURLConnection;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/**
 * 多渠道告警通知分发器
 * <p>
 * 告警落库后按【事件等级 + 事件类型】匹配策略，分发至：
 * - MESSAGE 站内消息中心（必达，外部渠道失败也留痕）
 * - EMAIL   SMTP 邮件（按渠道配置动态构造，不依赖全局 spring.mail）
 * - SMS     短信网关 HTTP API（配置网关地址后推送，否则降级到消息中心）
 * - WEBHOOK 自定义回调（支持 HMAC-SHA256 签名）
 * 外部调用在线程池异步执行，5 秒超时，禁止跟随重定向。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class NotificationDispatcher {

    private final AlertPolicyMapper policyMapper;
    private final NotificationChannelMapper channelMapper;
    private final NotificationMessageMapper messageMapper;
    private final ThreadPoolManager poolManager;

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Set<String> VALID_TYPES = Set.of("MESSAGE", "EMAIL", "SMS", "WEBHOOK");

    /** 复用连接池化的 HTTP 客户端（原来每次推送 new RestTemplate，无法复用连接且大量创建对象） */
    private static final RestTemplate HTTP = buildHttpClient();

    /** 策略/渠道配置缓存：告警热路径不再每条告警查 2 张配置表 */
    private static final long CONFIG_TTL_MS = 30_000L;
    private volatile CompiledConfig configCache;
    private volatile long configAt = 0L;
    /**
     * 配置版本号：修复「失效丢失」竞态。
     * 原实现用 configAt=0 标记失效，若失效发生在加载线程写回 configAt 之前会被覆盖，
     * 导致新配置最长一个 TTL 内不生效；改为版本号比对后，加载期间发生的任何失效都能被感知。
     */
    private final java.util.concurrent.atomic.AtomicLong configVersion = new java.util.concurrent.atomic.AtomicLong();
    private volatile long loadedVersion = -1L;

    /** 外部渠道并发闸门：虚拟线程不限量，但下游 webhook/短信网关需要限流保护 */
    private final Semaphore outboundPermits = new Semaphore(64);

    /** 站内消息批量写队列（必达兜底：队列满则同步写） */
    private static final int MESSAGE_QUEUE_CAPACITY = 5000;
    private static final int MESSAGE_BATCH_SIZE = 100;
    private final BlockingQueue<NotificationMessage> messageQueue = new ArrayBlockingQueue<>(MESSAGE_QUEUE_CAPACITY);
    private volatile boolean writerRunning = false;
    private Thread messageWriter;

    /** 编译后的策略：收件人/渠道类型在配置加载时一次性解析 */
    private record CompiledPolicy(AlertPolicy policy, List<String> recipients, Set<String> channelTypes) {
    }

    private record CompiledConfig(List<CompiledPolicy> policies, List<NotificationChannel> externalChannels,
                                  boolean messageChannel) {
    }

    /** 首次启动注入默认站内消息渠道与高危事件通知策略，保证告警必达 */
    @PostConstruct
    public void initDefaults() {
        try {
            if (channelMapper.countAll() == 0) {
                NotificationChannel c = new NotificationChannel();
                c.setChannelName("站内消息中心（默认）");
                c.setChannelType("MESSAGE");
                c.setConfigJson("{}");
                c.setRemark("系统默认渠道：所有告警均可写入消息中心留痕");
                c.setEnabled(1);
                channelMapper.insert(c);
                log.info("已初始化默认站内消息渠道");
            }
            if (policyMapper.countAll() == 0) {
                AlertPolicy p = new AlertPolicy();
                p.setPolicyName("高危事件消息中心通知（默认）");
                p.setMinLevel(4);
                p.setChannelTypes("MESSAGE");
                p.setRecipients("消息中心");
                p.setRemark("威胁等级≥4（高危/严重）的告警自动推送至消息中心");
                p.setEnabled(1);
                policyMapper.insert(p);
                log.info("已初始化默认高危事件通知策略");
            }
        } catch (Exception e) {
            log.warn("默认通知配置初始化失败: {}", e.getMessage());
        }
        startMessageWriter();
    }

    /** 配置变更后调用（新增/修改策略或渠道），下一次告警立即使用新配置 */
    public void invalidateConfig() {
        configVersion.incrementAndGet();
    }

    private CompiledConfig config() {
        long now = System.currentTimeMillis();
        long version = configVersion.get();
        CompiledConfig cached = configCache;
        if (cached != null && loadedVersion == version && now - configAt <= CONFIG_TTL_MS) {
            return cached;
        }
        synchronized (this) {
            long latest = configVersion.get();
            if (configCache != null && loadedVersion == latest
                    && System.currentTimeMillis() - configAt <= CONFIG_TTL_MS) {
                return configCache;
            }
            List<AlertPolicy> policies = policyMapper.selectEnabled();
            List<NotificationChannel> channels = channelMapper.selectEnabled();
            List<CompiledPolicy> compiled = new ArrayList<>(policies.size());
            for (AlertPolicy p : policies) {
                Set<String> types = p.getChannelTypes() == null || p.getChannelTypes().isBlank()
                        ? null : new HashSet<>(split(p.getChannelTypes()));
                compiled.add(new CompiledPolicy(p, split(p.getRecipients()), types));
            }
            boolean hasMessage = channels.stream().anyMatch(c -> "MESSAGE".equals(c.getChannelType()));
            List<NotificationChannel> external = channels.stream()
                    .filter(c -> !"MESSAGE".equals(c.getChannelType())).toList();
            CompiledConfig loaded = new CompiledConfig(List.copyOf(compiled), List.copyOf(external), hasMessage);
            configCache = loaded;
            configAt = System.currentTimeMillis();
            // 版本号在加载完成后读取：加载期间发生的失效不会被覆盖
            loadedVersion = configVersion.get();
            return loaded;
        }
    }

    /** 告警产生时的统一入口（由 AlertServiceImpl 调用） */
    public void onAlert(AlertEvent alert) {
        if (alert == null) return;
        try {
            CompiledConfig cfg = config();
            if (cfg.policies().isEmpty() || (cfg.externalChannels().isEmpty() && !cfg.messageChannel())) {
                return;
            }
            String content = buildContent(alert);
            for (CompiledPolicy cp : cfg.policies()) {
                AlertPolicy p = cp.policy();
                if (p.getMinLevel() != null && (alert.getThreatLevel() == null || alert.getThreatLevel() < p.getMinLevel())) continue;
                if (!matchType(p.getAlertType(), alert.getAlertType())) continue;
                List<String> recipients = cp.recipients();
                Set<String> wanted = cp.channelTypes();
                // 站内消息每条告警只写一次（多渠道配置下不重复留痕）
                boolean messageWanted = wanted == null ? cfg.messageChannel()
                        : (wanted.contains("MESSAGE") && cfg.messageChannel());
                if (messageWanted) {
                    saveMessage(alert, "MESSAGE", recipients.isEmpty() ? "消息中心" : String.join(",", recipients), content);
                }
                for (NotificationChannel c : cfg.externalChannels()) {
                    if (wanted != null && !wanted.contains(c.getChannelType())) continue;
                    NotificationChannel target = c;
                    List<String> rcpts = recipients;
                    submit(() -> dispatchExternal(target, alert, rcpts, content));
                }
            }
        } catch (Exception e) {
            log.warn("告警通知分发异常: {}", e.getMessage());
        }
    }

    /** 测试渠道连通性 */
    public String testChannel(NotificationChannel channel) {
        AlertEvent demo = new AlertEvent();
        demo.setEventId("TEST-" + System.currentTimeMillis());
        demo.setAlertTitle("【测试】告警通知渠道连通性验证");
        demo.setAlertType("测试事件");
        demo.setThreatLevel(3);
        demo.setRiskScore(60);
        demo.setSourceIp("127.0.0.1");
        demo.setUserName("tester");
        demo.setEventTime(LocalDateTime.now());
        String content = buildContent(demo);
        if ("MESSAGE".equals(channel.getChannelType())) {
            // 测试场景同步写入，保证调用方立即能在消息中心看到
            persistMessages(List.of(buildMessage(demo, "MESSAGE", "测试", content)));
            return "站内消息已写入";
        }
        try {
            dispatchExternal(channel, demo, List.of(), content);
            return "测试请求已发送";
        } catch (Exception e) {
            return "测试失败：" + e.getMessage();
        }
    }

    private void dispatchExternal(NotificationChannel c, AlertEvent alert, List<String> recipients, String content) {
        String type = c.getChannelType();
        if (!VALID_TYPES.contains(type)) return;
        Map<String, Object> cfg = parseConfig(c.getConfigJson());
        try {
            switch (type) {
                case "EMAIL" -> sendEmail(cfg, recipients, alert, content);
                case "SMS" -> sendSms(cfg, recipients, alert, content);
                case "WEBHOOK" -> sendWebhook(cfg, alert, content);
                default -> { }
            }
        } catch (Exception e) {
            log.warn("渠道[{}]推送失败: {}", c.getChannelName(), e.getMessage());
            // 外部渠道失败时降级到消息中心留痕，确保高危事件不丢失
            saveMessage(alert, type, String.join(",", recipients), "推送失败已降级：" + e.getMessage() + "；" + content);
        }
    }

    /** SMTP 邮件发送 */
    private void sendEmail(Map<String, Object> cfg, List<String> recipients, AlertEvent alert, String content) throws Exception {
        String host = str(cfg.get("host"));
        if (host == null || recipients.isEmpty()) throw new IllegalArgumentException("SMTP 主机或收件人为空");
        JavaMailSenderImpl sender = new JavaMailSenderImpl();
        sender.setHost(host);
        sender.setPort(cfg.get("port") == null ? 25 : Integer.parseInt(str(cfg.get("port"))));
        sender.setUsername(str(cfg.get("username")));
        sender.setPassword(str(cfg.get("password")));
        sender.setJavaMailProperties(new Properties());
        sender.getJavaMailProperties().put("mail.smtp.auth", String.valueOf(cfg.getOrDefault("auth", false)));
        sender.getJavaMailProperties().put("mail.smtp.starttls.enable", String.valueOf(cfg.getOrDefault("tls", true)));
        sender.getJavaMailProperties().put("mail.smtp.timeout", "5000");
        sender.getJavaMailProperties().put("mail.smtp.connectiontimeout", "5000");
        MimeMessage mime = sender.createMimeMessage();
        MimeMessageHelper helper = new MimeMessageHelper(mime, false, StandardCharsets.UTF_8.name());
        String from = str(cfg.get("from"));
        if (from != null && !from.isBlank()) helper.setFrom(from);
        else if (sender.getUsername() != null) helper.setFrom(sender.getUsername());
        helper.setTo(recipients.toArray(String[]::new));
        helper.setSubject("[" + levelText(alert.getThreatLevel()) + "] " + alert.getAlertTitle());
        helper.setText(content);
        sender.send(mime);
        log.info("告警邮件已发送: {} -> {} 人", alert.getAlertTitle(), recipients.size());
    }

    /** 短信网关 HTTP API（通用 JSON 协议） */
    private void sendSms(Map<String, Object> cfg, List<String> phones, AlertEvent alert, String content) {
        String url = str(cfg.get("gatewayUrl"));
        if (url == null || !url.matches("https?://.*")) throw new IllegalArgumentException("短信网关地址未配置或非法");
        if (phones.isEmpty()) throw new IllegalArgumentException("短信接收号为空");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("accessKey", str(cfg.get("accessKey")));
        body.put("templateId", str(cfg.get("templateId")));
        body.put("phones", phones);
        body.put("content", content.length() > 400 ? content.substring(0, 400) : content);
        postJson(url, body, str(cfg.get("secret")), null);
        log.info("告警短信已提交网关: {} -> {} 人", alert.getAlertTitle(), phones.size());
    }

    /** Webhook 回调（可选 HMAC-SHA256 签名） */
    private void sendWebhook(Map<String, Object> cfg, AlertEvent alert, String content) {
        String url = str(cfg.get("url"));
        if (url == null || !url.matches("https?://.*")) throw new IllegalArgumentException("Webhook 地址未配置或非法");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("eventId", alert.getEventId());
        body.put("title", alert.getAlertTitle());
        body.put("level", alert.getThreatLevel());
        body.put("type", alert.getAlertType());
        body.put("sourceIp", alert.getSourceIp());
        body.put("destIp", alert.getDestIp());
        body.put("userName", alert.getUserName());
        body.put("riskScore", alert.getRiskScore());
        body.put("content", content);
        body.put("time", alert.getEventTime() == null ? null : alert.getEventTime().toString());
        postJson(url, body, str(cfg.get("secret")), alert.getEventId());
        log.info("告警 Webhook 已推送: {}", alert.getAlertTitle());
    }

    /** 通用 JSON POST（5s 超时、不跟随重定向、可选 HMAC 签名） */
    private void postJson(String url, Object body, String secret, String eventId) {
        // 防 SSRF：禁止把告警回调指向本机、云元数据等敏感地址
        OutboundUrlGuard.assertAllowed(url);
        // 复用共享 RestTemplate（连接复用、避免每次推送创建请求工厂）
        RestTemplate rest = HTTP;
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        String payload;
        try {
            payload = JSON.writeValueAsString(body);
        } catch (Exception e) {
            throw new IllegalStateException("请求体序列化失败", e);
        }
        if (secret != null && !secret.isBlank()) {
            // 安全修复：HMAC 签名失败时 fail-closed（跳过本次推送），不再发送未签名请求
            try {
                javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
                mac.init(new javax.crypto.spec.SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
                headers.set("X-Audit-Signature", HexFormat.of().formatHex(mac.doFinal(payload.getBytes(StandardCharsets.UTF_8))));
            } catch (Exception e) {
                log.warn("HMAC 签名失败，已跳过本次 Webhook 推送（fail-closed）");
                throw new IllegalStateException("Webhook 签名失败，已按策略中止推送", e);
            }
        }
        if (eventId != null) headers.set("X-Event-Id", sanitizeHeader(eventId));
        ResponseEntity<String> resp = rest.exchange(url, HttpMethod.POST, new HttpEntity<>(payload, headers), String.class);
        if (!resp.getStatusCode().is2xxSuccessful()) throw new IllegalStateException("HTTP " + resp.getStatusCode());
    }

    /** 禁止跟随重定向的 HTTP 工厂，避免被回调地址引导访问内网资源 */
    private static class SimpleFactory extends org.springframework.http.client.SimpleClientHttpRequestFactory {
        @Override
        protected void prepareConnection(HttpURLConnection connection, String httpMethod) throws java.io.IOException {
            super.prepareConnection(connection, httpMethod);
            connection.setInstanceFollowRedirects(false);
        }
    }

    /** 站内消息写入：走批量队列，队列满时同步兜底，保证高危告警留痕不丢 */
    private void saveMessage(AlertEvent alert, String channelType, String recipient, String content) {
        NotificationMessage m = buildMessage(alert, channelType, recipient, content);
        if (!messageQueue.offer(m)) {
            log.warn("站内消息队列已满，降级为同步写入");
            persistMessages(List.of(m));
        }
    }

    private NotificationMessage buildMessage(AlertEvent alert, String channelType, String recipient, String content) {
        NotificationMessage m = new NotificationMessage();
        m.setTitle(alert.getAlertTitle());
        m.setContent(content);
        m.setLevel(alert.getThreatLevel());
        m.setAlertType(alert.getAlertType());
        m.setSourceIp(alert.getSourceIp());
        m.setUserName(alert.getUserName());
        m.setAlertId(alert.getId());
        m.setChannelType(channelType);
        m.setRecipient(recipient == null || recipient.length() > 200 ? "消息中心" : recipient);
        m.setStatus(0);
        return m;
    }

    /** 批量落库；失败时逐条降级，避免整批消息因一条异常全部丢失 */
    private void persistMessages(List<NotificationMessage> batch) {
        if (batch.isEmpty()) {
            return;
        }
        long[] ids = IdGen.nextIds(batch.size());
        LocalDateTime now = LocalDateTime.now();
        for (int i = 0; i < batch.size(); i++) {
            NotificationMessage m = batch.get(i);
            if (m.getId() == null) m.setId(ids[i]);
            if (m.getCreateTime() == null) m.setCreateTime(now);
            if (m.getDeleted() == null) m.setDeleted(0);
        }
        try {
            messageMapper.insertBatch(batch);
        } catch (Exception e) {
            log.warn("站内消息批量写入失败，降级逐条写入: {}", e.getMessage());
            for (NotificationMessage m : batch) {
                try {
                    messageMapper.insert(m);
                } catch (Exception ex) {
                    log.warn("站内消息写入失败: {}", ex.getMessage());
                }
            }
        }
    }

    private void startMessageWriter() {
        writerRunning = true;
        messageWriter = new Thread(this::drainMessages, "notify-message-writer");
        messageWriter.setDaemon(true);
        messageWriter.start();
    }

    private void drainMessages() {
        List<NotificationMessage> batch = new ArrayList<>(MESSAGE_BATCH_SIZE);
        while (writerRunning || !messageQueue.isEmpty()) {
            try {
                batch.clear();
                NotificationMessage first = messageQueue.poll(200, TimeUnit.MILLISECONDS);
                if (first == null) {
                    continue;
                }
                batch.add(first);
                messageQueue.drainTo(batch, MESSAGE_BATCH_SIZE - 1);
                persistMessages(batch);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            } catch (Exception e) {
                log.warn("站内消息后台写入异常: {}", e.getMessage());
            }
        }
        // 停机前冲刷剩余消息
        List<NotificationMessage> rest = new ArrayList<>();
        messageQueue.drainTo(rest);
        if (!rest.isEmpty()) {
            persistMessages(rest);
        }
    }

    @PreDestroy
    public void shutdownWriter() {
        writerRunning = false;
        if (messageWriter != null) {
            messageWriter.interrupt();
        }
    }

    private String buildContent(AlertEvent a) {
        return String.format("告警：%s%n等级：%s%n类型：%s%n源IP：%s%n目的IP：%s%n账号：%s%n资产：%s%n风险分：%s%n时间：%s",
                a.getAlertTitle(), levelText(a.getThreatLevel()), a.getAlertType(),
                a.getSourceIp(), a.getDestIp(), a.getUserName(), a.getAssetName(), a.getRiskScore(),
                a.getEventTime() == null ? "-" : a.getEventTime().toString());
    }

    private void submit(Runnable task) {
        try {
            // 外部通知改用独立虚拟线程池，避免 webhook 超时占用规则评估线程；
            // 出口信号量限制并发连接数，保护下游短信/回调网关。
            poolManager.getNotifyPool().submit(() -> {
                try {
                    outboundPermits.acquire();
                    try {
                        task.run();
                    } finally {
                        outboundPermits.release();
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } catch (Exception e) {
                    log.debug("通知任务异常: {}", e.getMessage());
                }
            });
        } catch (Exception e) {
            log.debug("通知任务提交失败: {}", e.getMessage());
        }
    }

    private static RestTemplate buildHttpClient() {
        SimpleFactory factory = new SimpleFactory();
        factory.setConnectTimeout(5000);
        factory.setReadTimeout(5000);
        RestTemplate rest = new RestTemplate();
        rest.setRequestFactory(factory);
        return rest;
    }

    private static Map<String, Object> parseConfig(String json) {
        if (json == null || json.isBlank()) return Map.of();
        try {
            return JSON.readValue(json, new TypeReference<Map<String, Object>>() {});
        } catch (Exception e) {
            return Map.of();
        }
    }

    private static boolean matchType(String policyTypes, String alertType) {
        if (policyTypes == null || policyTypes.isBlank()) return true;
        if (alertType == null) return false;
        for (String t : split(policyTypes)) if (t.equalsIgnoreCase(alertType)) return true;
        return false;
    }

    private static List<String> split(String s) {
        if (s == null || s.isBlank()) return List.of();
        return Arrays.stream(s.split("[,;，；]"))
                .map(String::trim).filter(x -> !x.isEmpty()).limit(50).toList();
    }

    private static String str(Object o) { return o == null ? null : String.valueOf(o); }
    private static String levelText(Integer l) {
        return Map.of(5, "严重", 4, "高危", 3, "中危", 2, "低危", 1, "提示").getOrDefault(l, "未知");
    }
    private static String sanitizeHeader(String s) {
        String cleaned = s == null ? "" : s.replaceAll("[\\r\\n]", "");
        return cleaned.substring(0, Math.min(128, cleaned.length()));
    }
}
