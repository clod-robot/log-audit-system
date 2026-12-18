package com.audit.collector.agent;

import com.audit.collector.core.DatasourceLifecycleManager;
import com.audit.common.BusinessException;
import com.audit.collector.core.IngestPipeline;
import com.audit.collector.core.LogNormalizer;
import com.audit.collector.entity.CollectAgent;
import com.audit.collector.entity.CollectDatasource;
import com.audit.collector.mapper.CollectAgentMapper;
import com.audit.collector.mapper.CollectDatasourceMapper;
import com.audit.collector.model.NormalizedLogEvent;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Agent 代理采集服务：注册发牌、心跳保活、令牌校验、批量上报入湖。
 * 令牌仅以 SHA-256 摘要存储，校验使用常量时间比较，防止时序侧信道。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AgentService {

    private final CollectAgentMapper agentMapper;
    private final CollectDatasourceMapper datasourceMapper;
    private final IngestPipeline pipeline;
    private final DatasourceLifecycleManager lifecycleManager;

    /** Agent 注册需携带的接入口令（生产必配，避免任意注册） */
    @Value("${audit.agent.enroll-token:}")
    private String enrollToken;

    /** 实际生效的接入口令：未配置时生成随机临时口令，绝不让注册接口裸奔 */
    private volatile String effectiveEnrollToken;

    private final SecureRandom random = new SecureRandom();

    /** agentId 允许字符集与长度（防止超长主键/特殊字符注入日志与 MQ 头） */
    private static final Pattern AGENT_ID_PATTERN = Pattern.compile("^[A-Za-z0-9_-]{8,64}$");

    @jakarta.annotation.PostConstruct
    public void initEnrollToken() {
        if (enrollToken != null && !enrollToken.isBlank()) {
            effectiveEnrollToken = enrollToken;
            return;
        }
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        effectiveEnrollToken = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        // 安全修复：绝不把临时口令写入日志（日志常被采集进本系统或外发，等于口令泄露）。
        // 口令仅存在于内存且重启失效；如需固定口令请通过环境变量配置。
        log.warn("未配置 audit.agent.enroll-token，已生成随机临时接入口令（仅内存保存，重启失效，不打印）。"
                + "请尽快在环境变量中配置固定口令并重启，否则重启后 Agent 需重新注册。");
    }

    public record RegisterResult(String agentId, String token) {
    }

    public RegisterResult register(String agentId, String agentName, String hostIp, String hostName,
                                   String os, String version, String enroll) {
        String expected = effectiveEnrollToken == null ? enrollToken : effectiveEnrollToken;
        if (expected != null && !expected.isBlank()) {
            if (enroll == null || !MessageDigest.isEqual(
                    expected.getBytes(StandardCharsets.UTF_8), enroll.getBytes(StandardCharsets.UTF_8))) {
                throw new SecurityException("Agent 注册口令错误");
            }
        }
        boolean explicitId = agentId != null && !agentId.isBlank();
        String id = explicitId ? agentId.trim() : java.util.UUID.randomUUID().toString().replace("-", "");
        // 安全修复 P0-2：客户端自报 agentId 必须限字符集与长度，避免超长主键/特殊字符
        if (explicitId && !AGENT_ID_PATTERN.matcher(id).matches()) {
            throw new BusinessException(400, "agentId 仅允许字母、数字、下划线、短横线，长度 8-64");
        }
        String token = newToken();
        CollectAgent existing = agentMapper.selectByAgentId(id);
        // 安全修复 P0-2：已注册（含已禁用）的 Agent 一律拒绝重复注册。
        // 原实现会直接覆盖 tokenHash 并复活 status=0，任何人知道 agentId 即可劫持采集通道。
        if (existing != null) {
            throw new BusinessException(409, "Agent 已注册，禁止重复注册或覆盖令牌");
        }
        CollectAgent agent = new CollectAgent();
        agent.setAgentId(id);
        agent.setAgentName(truncate(agentName, 120));
        agent.setHostIp(truncate(hostIp, 60));
        agent.setHostName(truncate(hostName, 120));
        agent.setOs(truncate(os, 60));
        agent.setVersion(truncate(version, 30));
        agent.setTokenHash(sha256(token));
        agent.setStatus(1);
        agent.setLastHeartbeat(LocalDateTime.now());
        agent.setLogCount(0L);
        agent.setConfigJson("{\"intervalSec\":30,\"batchSize\":200,\"paths\":[]}");
        try {
            agentMapper.insert(agent);
        } catch (org.springframework.dao.DuplicateKeyException e) {
            // 并发注册同一 agentId 时由唯一索引兜底，同样按冲突返回，避免产生重复 Agent
            throw new BusinessException(409, "Agent 已注册，禁止重复注册或覆盖令牌");
        }
        log.info("Agent 注册成功: {} ({})", id, hostIp);
        return new RegisterResult(id, token);
    }

    /** 校验令牌（不存在/不匹配均返回 null） */
    public CollectAgent authenticate(String agentId, String token) {
        if (agentId == null || token == null || token.isBlank()) {
            return null;
        }
        CollectAgent agent = agentMapper.selectByAgentId(agentId);
        if (agent == null || agent.getTokenHash() == null) {
            return null;
        }
        byte[] expected = agent.getTokenHash().getBytes(StandardCharsets.US_ASCII);
        byte[] actual = sha256(token).getBytes(StandardCharsets.US_ASCII);
        return MessageDigest.isEqual(expected, actual) ? agent : null;
    }

    public void heartbeat(CollectAgent agent, String hostIp) {
        CollectAgent update = new CollectAgent();
        update.setId(agent.getId());
        update.setStatus(1);
        update.setLastHeartbeat(LocalDateTime.now());
        if (hostIp != null && !hostIp.isBlank()) {
            update.setHostIp(truncate(hostIp, 60));
        }
        agentMapper.updateById(update);
    }

    /** 批量上报：支持字符串数组或对象数组 */
    public int upload(CollectAgent agent, List<Object> items) {
        Long datasourceId = defaultAgentDatasourceId();
        CollectDatasource ds = datasourceId == null ? null : datasourceMapper.selectById(datasourceId);
        int count = 0;
        for (Object item : items) {
            NormalizedLogEvent ev;
            if (item instanceof Map<?, ?> map) {
                Map<String, Object> row = new LinkedHashMap<>();
                map.forEach((k, v) -> row.put(String.valueOf(k), v));
                ev = LogNormalizer.fromMap(row, ds, agent.getHostIp(), String.valueOf(row));
            } else if (item instanceof String text) {
                ev = LogNormalizer.normalize(text, ds, agent.getHostIp());
            } else {
                continue;
            }
            if (ev != null) {
                ev.setDatasource(ds == null ? "agent-" + agent.getAgentId() : ds.getSourceName());
                ev.setHostName(ev.getHostName() == null ? agent.getHostName() : ev.getHostName());
                pipeline.ingest(ev, datasourceId);
                count++;
            }
        }
        CollectAgent update = new CollectAgent();
        update.setId(agent.getId());
        update.setStatus(1);
        update.setLastHeartbeat(LocalDateTime.now());
        agentMapper.updateById(update);
        agentMapper.incrementLogCount(agent.getId(), count);
        return count;
    }

    /** 首次上报时自动创建“Agent 代理接入”数据源，便于统一统计与可见 */
    private synchronized Long defaultAgentDatasourceId() {
        CollectDatasource ds = datasourceMapper.selectFirstEnabledByProtocol("AGENT");
        if (ds != null) {
            return ds.getId();
        }
        CollectDatasource created = new CollectDatasource();
        created.setSourceName("Agent 代理接入");
        created.setProtocol("AGENT");
        created.setAssetCategory("主机");
        created.setEnabled(1);
        created.setHealthStatus(1);
        created.setRemark("内网主机/数据库/中间件 Agent 主动上报");
        datasourceMapper.insert(created);
        lifecycleManager.startOne(created);
        return created.getId();
    }

    public String rotateToken(Long id) {
        CollectAgent agent = agentMapper.selectById(id);
        if (agent == null) {
            throw new IllegalArgumentException("Agent 不存在");
        }
        String token = newToken();
        CollectAgent update = new CollectAgent();
        update.setId(id);
        update.setTokenHash(sha256(token));
        agentMapper.updateById(update);
        return token;
    }

    private String newToken() {
        byte[] b = new byte[32];
        random.nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    static String sha256(String value) {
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

    private static String truncate(String s, int max) {
        if (s == null) {
            return null;
        }
        return s.length() > max ? s.substring(0, max) : s;
    }
}
