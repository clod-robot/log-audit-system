package com.audit.analyze.correlation;

import com.audit.concurrent.ThreadPoolManager;
import com.audit.entity.AuditLog;
import com.audit.entity.EventChain;
import com.audit.mapper.AuditLogMapper;
import com.audit.mapper.EventChainMapper;
import com.audit.query.AuditLogQuery;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.security.MessageDigest;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

/**
 * 多维度关联分析引擎
 * <p>
 * 打破单设备日志的信息孤岛：以【源IP / 账号 / 目的资产】三个维度为主体，
 * 聚合时间窗口内跨越多台设备（≥2 台）的日志事件，按时间轴还原事件完整链路。
 * <ul>
 *   <li>定时分析：每 10 分钟对最近 30 分钟窗口滚动分析，chainKey 去重保证幂等</li>
 *   <li>手动触发：POST /correlation/analyze?hours=N 支持回溯任意时段</li>
 *   <li>链路风险：max(事件风险分) + 跨设备广度加分，综合评分并映射威胁等级</li>
 * </ul>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CorrelationService {

    private final AuditLogMapper auditLogMapper;
    private final EventChainMapper chainMapper;
    private final ThreadPoolManager poolManager;

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    /** 单次分析最大事件数，防止超长窗口拖垮内存 */
    private static final int MAX_EVENTS = 20000;
    /** 构成链路的最小跨设备数 */
    private static final int MIN_DEVICES = 2;

    /** 定时滚动分析：每 10 分钟分析最近 30 分钟（重叠窗口 + chainKey 幂等去重） */
    @Scheduled(fixedDelay = 600_000, initialDelay = 90_000)
    public void scheduledAnalyze() {
        if (!com.audit.utils.RoleGuard.isWeb()) return; // 定时任务仅 web 主进程执行
        try {
            poolManager.getAlertPool().submit(() -> {
                try {
                    int n = analyze(1);
                    if (n > 0) log.info("定时关联分析完成，新增事件链 {} 条", n);
                } catch (Exception e) {
                    log.warn("定时关联分析异常: {}", e.getMessage());
                }
            });
        } catch (Exception e) {
            log.warn("关联分析任务提交失败: {}", e.getMessage());
        }
    }

    /**
     * 分析最近 hours 小时的日志，构建跨设备事件链
     * @return 新增链路数量
     */
    public int analyze(int hours) {
        int window = Math.max(1, Math.min(hours, 24 * 7));
        LocalDateTime end = LocalDateTime.now();
        LocalDateTime start = end.minusHours(window);
        return analyze(start, end);
    }

    /**
     * 分析指定时间范围的日志（多维度：源IP / 账号 / 目的资产）
     */
    public int analyze(LocalDateTime start, LocalDateTime end) {
        AuditLogQuery q = new AuditLogQuery();
        q.startTime = start;
        q.endTime = end;
        q.offset = 0;
        q.limit = MAX_EVENTS;
        List<AuditLog> logs = auditLogMapper.search(q);
        if (logs == null || logs.isEmpty()) return 0;
        // 检索默认按时间倒序返回，链路还原需要正序时间轴
        logs.sort(Comparator.comparing(AuditLog::getLogTime,
                Comparator.nullsLast(Comparator.naturalOrder())));

        String bucket = start.toLocalDate().toString();
        int created = 0;
        // 维度1：源IP；维度2：账号；维度3：目的IP —— 三维度全量还原
        created += buildChains("SOURCE_IP", groupBy(logs, AuditLog::getSourceIp), bucket);
        created += buildChains("USER_NAME", groupBy(logs, AuditLog::getUserName), bucket);
        created += buildChains("DEST_IP", groupBy(logs, AuditLog::getDestIp), bucket);
        return created;
    }

    /** 单次遍历分组：每个元素只取一次维度值（原实现 filter + groupingBy 对同一 key 调用 3 次） */
    private Map<String, List<AuditLog>> groupBy(List<AuditLog> logs,
                                                java.util.function.Function<AuditLog, String> keyFn) {
        Map<String, List<AuditLog>> groups = new LinkedHashMap<>();
        for (AuditLog l : logs) {
            String key = keyFn.apply(l);
            if (key == null || key.isBlank() || "127.0.0.1".equals(key) || "0.0.0.0".equals(key)) {
                continue;
            }
            groups.computeIfAbsent(key, k -> new ArrayList<>()).add(l);
        }
        return groups;
    }

    /** 对单个维度的分组结果构建跨设备链路 */
    private int buildChains(String dimension, Map<String, List<AuditLog>> groups, String bucket) {
        int created = 0;
        for (Map.Entry<String, List<AuditLog>> e : groups.entrySet()) {
            List<AuditLog> events = e.getValue();
            // 一次遍历完成设备去重、告警数、最高威胁等级、最高风险分统计（原实现 4 次全量 stream）
            Set<String> devices = new HashSet<>();
            int alertCount = 0;
            int maxThreatLevel = Integer.MIN_VALUE;
            int maxRisk = 0;
            for (AuditLog l : events) {
                String device = l.getHostName() == null || l.getHostName().isBlank()
                        ? l.getSourceIp() : l.getHostName();
                if (device != null) {
                    devices.add(device);
                }
                Integer risk = l.getRiskScore();
                if (risk != null) {
                    if (risk >= 60) alertCount++;
                    if (risk > maxRisk) maxRisk = risk;
                }
                Integer threat = l.getThreatLevel();
                if (threat != null && threat > maxThreatLevel) maxThreatLevel = threat;
            }
            long deviceCount = devices.size();
            if (deviceCount < MIN_DEVICES || events.size() < 3) continue;
            // 单主体单窗口事件过多时截断，保留最近 200 条构建链路明细
            List<AuditLog> detail = events.size() > 200
                    ? events.subList(events.size() - 200, events.size()) : events;

            String chainKey = sha1(dimension + "|" + e.getKey() + "|" + bucket);
            if (chainMapper.countByChainKey(chainKey) > 0) continue;

            EventChain chain = new EventChain();
            chain.setChainKey(chainKey);
            chain.setDimension(dimension);
            chain.setDimKey(truncate(e.getKey(), 64));
            chain.setDeviceCount((int) deviceCount);
            chain.setEventCount(events.size());
            chain.setAlertCount(alertCount);
            chain.setMaxThreatLevel(maxThreatLevel == Integer.MIN_VALUE ? 2 : maxThreatLevel);
            // 跨设备广度加分：每多一台设备 +5，封顶 +30 —— 设备越广，链路越接近真实攻击/横向移动
            int breadthBonus = Math.min(30, (int) deviceCount * 5);
            chain.setRiskScore(Math.min(100, maxRisk + breadthBonus));
            chain.setStartTime(events.get(0).getLogTime());
            chain.setEndTime(events.get(events.size() - 1).getLogTime());
            chain.setChainTitle(dimension + " " + e.getKey() + " 跨" + deviceCount + "台设备事件链");
            chain.setStatus(0);
            chain.setChainJson(buildChainJson(e.getKey(), dimension, detail));
            try {
                chainMapper.insert(chain);
                created++;
            } catch (Exception ex) {
                log.debug("事件链插入失败(可能并发去重): {}", ex.getMessage());
            }
        }
        return created;
    }

    /** 构建链路明细 JSON：时间轴事件节点（设备/主体/事件/等级） */
    private String buildChainJson(String key, String dimension, List<AuditLog> events) {
        try {
            Map<String, Object> root = new LinkedHashMap<>();
            root.put("dimension", dimension);
            root.put("key", key);
            List<Map<String, Object>> nodes = new ArrayList<>();
            int seq = 1;
            for (AuditLog l : events) {
                Map<String, Object> n = new LinkedHashMap<>();
                n.put("seq", seq++);
                n.put("time", l.getLogTime() == null ? null : l.getLogTime().format(TS));
                n.put("device", l.getHostName() == null || l.getHostName().isBlank() ? "未知设备" : l.getHostName());
                n.put("sourceIp", l.getSourceIp());
                n.put("destIp", l.getDestIp());
                n.put("user", l.getUserName());
                n.put("event", l.getEventName() == null || l.getEventName().isBlank() ? "日志事件" : l.getEventName());
                n.put("category", l.getEventCategory());
                n.put("level", l.getThreatLevel());
                n.put("risk", l.getRiskScore());
                n.put("vendor", l.getVendor());
                String msg = l.getRawMessage();
                if (msg != null && msg.length() > 160) msg = msg.substring(0, 160);
                n.put("message", msg);
                nodes.add(n);
            }
            root.put("nodes", nodes);
            return JSON.writeValueAsString(root);
        } catch (Exception ex) {
            return "{\"error\":\"" + ex.getMessage() + "\"}";
        }
    }

    private static String sha1(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-1");
            byte[] d = md.digest(s.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : d) sb.append(String.format("%02x", b));
            return sb.substring(0, 40);
        } catch (Exception e) {
            return String.valueOf(s.hashCode());
        }
    }

    private static String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() > max ? s.substring(0, max) : s;
    }
}
