package com.audit.analyze.behavior;

import com.audit.analyze.DetectionQueryCache;
import com.audit.concurrent.ThreadPoolManager;
import com.audit.entity.AuditLog;
import com.audit.entity.BehaviorAnomaly;
import com.audit.entity.BehaviorBaseline;
import com.audit.mapper.AuditLogMapper;
import com.audit.mapper.BehaviorAnomalyMapper;
import com.audit.mapper.BehaviorBaselineMapper;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.TimeUnit;

/**
 * 异常行为识别服务（机器学习式基线建模 + 偏离检测）
 * <p>
 * 基线建模（每小时定时训练，滑动 14 天窗口，四类维度）：
 * <ul>
 *   <li>LOGIN_HOUR：用户登录时段直方图 —— 非常规时段操作识别</li>
 *   <li>LOGIN_IP：用户登录来源 IP 分布 —— 陌生来源登录识别</li>
 *   <li>OP_FREQ：用户日操作量均值/标准差 —— 操作频率突增识别（Z-Score）</li>
 *   <li>TRAFFIC：资产生日志量均值/标准差 —— 流量异常识别（Z-Score）</li>
 * </ul>
 * 实时检测：日志入库后异步评估，偏离超过 3σ 或时段概率过低即生成异常事件（Redis 去重）。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class BehaviorBaselineService {

    private final AuditLogMapper auditLogMapper;
    private final BehaviorBaselineMapper baselineMapper;
    private final BehaviorAnomalyMapper anomalyMapper;
    private final RedisTemplate<String, Object> redisTemplate;
    private final ThreadPoolManager poolManager;
    /** OPT-C4：检测查询短 TTL 缓存（基线 / 计数），降低实时检测对 MySQL 的重复单行查询 */
    private final DetectionQueryCache queryCache;

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int TRAIN_DAYS = 14;
    /** 最小样本量：不足时视为冷启动，不产出异常，避免误报 */
    private static final long MIN_HOUR_SAMPLES = 100;
    private static final long MIN_IP_SAMPLES = 30;
    private static final double HOUR_P_THRESHOLD = 0.02;
    private static final double ZSCORE_THRESHOLD = 3.0;

    /** 每小时第 10 分定时训练基线 */
    @Scheduled(cron = "0 10 * * * ?")
    public void scheduledTrain() {
        if (!com.audit.utils.RoleGuard.isWeb()) return; // 定时任务仅 web 主进程执行
        try {
            int n = trainAll();
            log.info("行为基线定时训练完成，更新 {} 条", n);
        } catch (Exception e) {
            log.warn("行为基线训练异常: {}", e.getMessage());
        }
    }

    /** 全量训练：更新四类基线，返回更新条数 */
    public int trainAll() {
        LocalDateTime from = LocalDateTime.now().minusDays(TRAIN_DAYS);
        int updated = 0;
        updated += trainLoginHour(from);
        updated += trainLoginIp(from);
        updated += trainOpFreq(from);
        updated += trainTraffic(from);
        return updated;
    }

    /** 维度1：用户登录时段直方图 */
    private int trainLoginHour(LocalDateTime from) {
        List<Map<String, Object>> rows = auditLogMapper.userHourHistogram(from);
        Map<String, Map<Integer, Long>> hist = new HashMap<>();
        for (Map<String, Object> r : rows) {
            String user = str(r.get("k"));
            Integer hour = toInt(r.get("h"));
            Long c = toLong(r.get("c"));
            if (user == null || hour == null || c == null) continue;
            hist.computeIfAbsent(user, x -> new HashMap<>()).merge(hour, c, Long::sum);
        }
        int n = 0;
        for (var e : hist.entrySet()) {
            long total = e.getValue().values().stream().mapToLong(Long::longValue).sum();
            if (total < 20) continue; // 样本过少不建模
            BehaviorBaseline b = upsert("USER", e.getKey(), "LOGIN_HOUR", json(e.getValue()), total, null, null);
            if (b != null) n++;
        }
        return n;
    }

    /** 维度2：用户登录来源 IP 分布 */
    private int trainLoginIp(LocalDateTime from) {
        List<Map<String, Object>> rows = auditLogMapper.userIpDistribution(from);
        Map<String, Map<String, Long>> dist = new HashMap<>();
        for (Map<String, Object> r : rows) {
            String user = str(r.get("k"));
            String ip = str(r.get("ip"));
            Long c = toLong(r.get("c"));
            if (user == null || ip == null || c == null) continue;
            dist.computeIfAbsent(user, x -> new HashMap<>()).merge(ip, c, Long::sum);
        }
        int n = 0;
        for (var e : dist.entrySet()) {
            long total = e.getValue().values().stream().mapToLong(Long::longValue).sum();
            if (total < 20) continue;
            BehaviorBaseline b = upsert("USER", e.getKey(), "LOGIN_IP", json(e.getValue()), total, null, null);
            if (b != null) n++;
        }
        return n;
    }

    /** 维度3：用户日操作频率（均值/标准差） */
    private int trainOpFreq(LocalDateTime from) {
        List<Map<String, Object>> rows = auditLogMapper.userDailyCount(from);
        Map<String, Map<String, Long>> daily = new HashMap<>();
        for (Map<String, Object> r : rows) {
            String user = str(r.get("k"));
            String day = str(r.get("d"));
            Long c = toLong(r.get("c"));
            if (user == null || day == null || c == null) continue;
            daily.computeIfAbsent(user, x -> new HashMap<>()).merge(day, c, Long::sum);
        }
        return trainDailyStats(daily, "USER", "OP_FREQ");
    }

    /** 维度4：资产生日志流量（均值/标准差） */
    private int trainTraffic(LocalDateTime from) {
        List<Map<String, Object>> rows = auditLogMapper.assetDailyCount(from);
        Map<String, Map<String, Long>> daily = new HashMap<>();
        for (Map<String, Object> r : rows) {
            String host = str(r.get("k"));
            String day = str(r.get("d"));
            Long c = toLong(r.get("c"));
            if (host == null || day == null || c == null) continue;
            daily.computeIfAbsent(host, x -> new HashMap<>()).merge(day, c, Long::sum);
        }
        return trainDailyStats(daily, "ASSET", "TRAFFIC");
    }

    /** 日粒度统计建模：均值 + 标准差 */
    private int trainDailyStats(Map<String, Map<String, Long>> daily, String subjectType, String dimension) {
        int n = 0;
        for (var e : daily.entrySet()) {
            Map<String, Long> byDay = e.getValue();
            if (byDay.size() < 5) continue; // 至少 5 天样本
            double[] vals = byDay.values().stream().mapToDouble(Long::doubleValue).toArray();
            double mean = Arrays.stream(vals).average().orElse(0);
            double std = Math.sqrt(Arrays.stream(vals).map(v -> (v - mean) * (v - mean)).average().orElse(0));
            BehaviorBaseline b = upsert(subjectType, e.getKey(), dimension, json(byDay), (long) vals.length, mean, std);
            if (b != null) n++;
        }
        return n;
    }

    /** 基线 upsert（主体+维度唯一） */
    private BehaviorBaseline upsert(String subjectType, String subjectKey, String dimension,
                                    String baselineJson, long sampleCount, Double mean, Double std) {
        try {
            BehaviorBaseline existing = baselineMapper.selectBySubjectDimension(subjectType, subjectKey, dimension);
            BehaviorBaseline b = existing == null ? new BehaviorBaseline() : existing;
            b.setSubjectType(subjectType);
            b.setSubjectKey(subjectKey);
            b.setDimension(dimension);
            b.setBaselineJson(baselineJson);
            b.setSampleCount(sampleCount);
            b.setMeanValue(mean);
            b.setStdValue(std);
            b.setLastTrainTime(LocalDateTime.now());
            if (existing == null) baselineMapper.insert(b);
            else baselineMapper.updateById(b);
            queryCache.invalidate(DetectionQueryCache.Kind.BASELINE, baselineKey(subjectType, subjectKey, dimension));
            return b;
        } catch (Exception ex) {
            log.debug("基线 upsert 失败 {} {} {}: {}", subjectType, subjectKey, dimension, ex.getMessage());
            return null;
        }
    }

    // ==================== 实时偏离检测 ====================

    /** 日志入库后的实时检测入口（异步执行，不阻塞入库主流程） */
    public void detectAsync(AuditLog logEntity) {
        if (logEntity == null) return;
        try {
            poolManager.getAlertPool().submit(() -> {
                try {
                    detect(logEntity);
                } catch (Exception e) {
                    log.debug("行为偏离检测异常: {}", e.getMessage());
                }
            });
        } catch (Exception ignored) {
            // 队列饱和时静默丢弃，检测是尽力而为的能力
        }
    }

    /**
     * OPT-C4：同步检测入口，供 {@code consumeDetectPool} 任务内直接调用，
     * 避免再向 {@code alertPool} 二次提交（该池已是独立有界池，拒绝由调用方计数）。
     */
    public void detectNow(AuditLog logEntity) {
        if (logEntity == null) return;
        try {
            detect(logEntity);
        } catch (Exception e) {
            log.debug("行为偏离检测异常: {}", e.getMessage());
        }
    }

    private static String baselineKey(String subjectType, String subjectKey, String dimension) {
        return subjectType + '|' + subjectKey + '|' + dimension;
    }

    /** OPT-C4：带短 TTL 缓存的基线查询（TTL 内同一主体只回源一次） */
    private BehaviorBaseline cachedBaseline(String subjectType, String subjectKey, String dimension) {
        return queryCache.get(DetectionQueryCache.Kind.BASELINE,
                baselineKey(subjectType, subjectKey, dimension),
                () -> baselineMapper.selectBySubjectDimension(subjectType, subjectKey, dimension));
    }

    /** OPT-C4：用户从 from 起的计数（按 from 分桶缓存，默认 10s 近似实时） */
    private long cachedUserCount(String userName, LocalDateTime from) {
        return queryCache.get(DetectionQueryCache.Kind.COUNT,
                "baseline-user|" + userName + '|' + from,
                () -> auditLogMapper.countByUserSince(userName, from));
    }

    /** OPT-C4：主机从 from 起的计数（按 from 分桶缓存） */
    private long cachedHostCount(String hostName, LocalDateTime from) {
        return queryCache.get(DetectionQueryCache.Kind.COUNT,
                "baseline-host|" + hostName + '|' + from,
                () -> auditLogMapper.countByHostSince(hostName, from));
    }

    private void detect(AuditLog l) {
        if (l.getUserName() != null && !l.getUserName().isBlank()) {
            detectLoginHour(l);
            detectLoginIp(l);
            detectOpFreq(l);
        }
        if (l.getHostName() != null && !l.getHostName().isBlank()) {
            detectTraffic(l);
        }
    }

    /** 非常规时段操作：该用户该小时历史概率 < 2% 且样本充足 */
    private void detectLoginHour(AuditLog l) {
        BehaviorBaseline b = cachedBaseline("USER", l.getUserName(), "LOGIN_HOUR");
        if (b == null || b.getSampleCount() == null || b.getSampleCount() < MIN_HOUR_SAMPLES) return;
        try {
            Map<Integer, Long> hist = JSON.readValue(b.getBaselineJson(), new TypeReference<Map<Integer, Long>>() {});
            long total = hist.values().stream().mapToLong(Long::longValue).sum();
            if (total <= 0) return;
            int hour = (l.getLogTime() == null ? LocalDateTime.now() : l.getLogTime()).getHour();
            double p = hist.getOrDefault(hour, 0L) / (double) total;
            if (p < HOUR_P_THRESHOLD) {
                raiseAnomaly("USER", l.getUserName(), "LOGIN_HOUR", "非常规时段操作",
                        (int) Math.min(100, Math.round((HOUR_P_THRESHOLD - p) * 2000) + 60),
                        "时段 " + hour + " 点（历史占比 " + String.format("%.2f%%", p * 100) + "）",
                        "该用户常规活跃时段直方图", l,
                        Map.of("hour", hour, "probability", p, "samples", total));
            }
        } catch (Exception ignored) {
        }
    }

    /** 陌生来源登录：来源 IP 不在 14 天基线内 */
    private void detectLoginIp(AuditLog l) {
        if (l.getSourceIp() == null || l.getSourceIp().isBlank()) return;
        BehaviorBaseline b = cachedBaseline("USER", l.getUserName(), "LOGIN_IP");
        if (b == null || b.getSampleCount() == null || b.getSampleCount() < MIN_IP_SAMPLES) return;
        try {
            Map<String, Long> dist = JSON.readValue(b.getBaselineJson(), new TypeReference<Map<String, Long>>() {});
            if (!dist.containsKey(l.getSourceIp())) {
                raiseAnomaly("USER", l.getUserName(), "LOGIN_IP", "异常来源登录",
                        75,
                        "新来源IP " + l.getSourceIp(),
                        "历史来源 " + dist.keySet().stream().limit(5).toList() + " 等",
                        l, Map.of("ip", l.getSourceIp(), "knownSources", dist.size()));
            }
        } catch (Exception ignored) {
        }
    }

    /** 操作频率异常：当日操作量 Z-Score > 3 */
    private void detectOpFreq(AuditLog l) {
        BehaviorBaseline b = cachedBaseline("USER", l.getUserName(), "OP_FREQ");
        if (b == null || b.getMeanValue() == null || b.getStdValue() == null) return;
        long todayCount = cachedUserCount(l.getUserName(), LocalDate.now().atStartOfDay());
        double z = zScore(todayCount, b.getMeanValue(), b.getStdValue());
        if (z > ZSCORE_THRESHOLD) {
            raiseAnomaly("USER", l.getUserName(), "OP_FREQ", "操作频率异常",
                    (int) Math.min(100, Math.round(z * 15)),
                    "今日 " + todayCount + " 条操作",
                    String.format("基线均值 %.1f ± %.1f", b.getMeanValue(), b.getStdValue()),
                    l, Map.of("today", todayCount, "mean", b.getMeanValue(), "std", b.getStdValue(), "z", z));
        }
    }

    /** 资产流量异常：当日生日志量 Z-Score > 3 */
    private void detectTraffic(AuditLog l) {
        BehaviorBaseline b = cachedBaseline("ASSET", l.getHostName(), "TRAFFIC");
        if (b == null || b.getMeanValue() == null || b.getStdValue() == null) return;
        long todayCount = cachedHostCount(l.getHostName(), LocalDate.now().atStartOfDay());
        double z = zScore(todayCount, b.getMeanValue(), b.getStdValue());
        if (z > ZSCORE_THRESHOLD) {
            raiseAnomaly("ASSET", l.getHostName(), "TRAFFIC", "资产生日志流量突增",
                    (int) Math.min(100, Math.round(z * 15)),
                    "今日 " + todayCount + " 条日志",
                    String.format("基线均值 %.1f ± %.1f", b.getMeanValue(), b.getStdValue()),
                    l, Map.of("today", todayCount, "mean", b.getMeanValue(), "std", b.getStdValue(), "z", z));
        }
    }

    private static double zScore(long actual, double mean, double std) {
        if (std <= 0.0001) return actual > mean * 5 && actual > 50 ? 10 : 0;
        return (actual - mean) / std;
    }

    /** 生成异常事件（Redis 6 小时窗口去重） */
    private void raiseAnomaly(String subjectType, String subjectKey, String dimension, String anomalyType,
                              int score, String actual, String expected, AuditLog l, Map<String, Object> detail) {
        String dedupKey = "behavior:anomaly:" + subjectType + ":" + subjectKey + ":" + anomalyType + ":"
                + LocalDate.now();
        Boolean first = redisTemplate.opsForValue().setIfAbsent(dedupKey, "1", 6, TimeUnit.HOURS);
        if (!Boolean.TRUE.equals(first)) return;
        try {
            BehaviorAnomaly a = new BehaviorAnomaly();
            a.setSubjectType(subjectType);
            a.setSubjectKey(subjectKey);
            a.setDimension(dimension);
            a.setAnomalyType(anomalyType);
            a.setDeviationScore(Math.max(1, Math.min(100, score)));
            a.setActualValue(actual);
            a.setExpectedValue(expected);
            a.setDetailJson(json(detail));
            a.setStatus(0);
            a.setEventTime(l.getLogTime() == null ? LocalDateTime.now() : l.getLogTime());
            anomalyMapper.insert(a);
            log.info("异常行为: [{}] {} {} 实际={} 期望={}", anomalyType, subjectType, subjectKey, actual, expected);
        } catch (Exception e) {
            log.debug("异常行为落库失败: {}", e.getMessage());
        }
    }

    private static String json(Object o) {
        try {
            return JSON.writeValueAsString(o);
        } catch (Exception e) {
            return "{}";
        }
    }

    private static String str(Object o) {
        return o == null ? null : o.toString();
    }

    private static Integer toInt(Object o) {
        if (o == null) return null;
        if (o instanceof Number n) return n.intValue();
        try {
            return Integer.parseInt(o.toString());
        } catch (Exception e) {
            return null;
        }
    }

    private static Long toLong(Object o) {
        if (o == null) return null;
        if (o instanceof Number n) return n.longValue();
        try {
            return Long.parseLong(o.toString());
        } catch (Exception e) {
            return null;
        }
    }
}
