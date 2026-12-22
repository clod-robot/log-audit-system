package com.audit.ueba;

import com.audit.common.PageResult;
import com.audit.entity.AlertEvent;
import com.audit.entity.BehaviorAnomaly;
import com.audit.entity.EntityRiskSnapshot;
import com.audit.entity.IocHit;
import com.audit.mapper.AlertEventMapper;
import com.audit.mapper.BehaviorAnomalyMapper;
import com.audit.mapper.EntityRiskSnapshotMapper;
import com.audit.mapper.IocHitMapper;
import com.audit.mapper.ResponseExecutionMapper;
import com.audit.mybatis.IdGen;
import com.audit.security.DataScopeHelper;
import com.audit.utils.RoleGuard;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 实体风险快照计算与查询（R3）。
 *
 * <p>重算流程（定时 / 手动）：读取时间窗内告警、IOC 命中、行为异常、响应执行四类信号 →
 * 映射到 USER / HOST / IP / ASSET 实体 → 按 {@link RiskScoringService} 衰减计分 →
 * 一跳风险传播（用户 → 主机 → 资源 IP，基于窗口内告警共现关系，上限可配）→
 * 覆盖写 entity_risk_snapshot 并删除非本批次的旧快照。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class EntityRiskService {

    public static final String USER = "USER";
    public static final String HOST = "HOST";
    public static final String IP = "IP";
    public static final String ASSET = "ASSET";
    public static final Set<String> ENTITY_TYPES = Set.of(USER, HOST, IP, ASSET);

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final int BATCH = 500;

    private final AlertEventMapper alertEventMapper;
    private final IocHitMapper iocHitMapper;
    private final BehaviorAnomalyMapper anomalyMapper;
    private final ResponseExecutionMapper responseExecutionMapper;
    private final EntityRiskSnapshotMapper snapshotMapper;
    private final RiskScoringService scoring;
    private final UebaProperties props;

    /** G4 数据范围（可选注入：单测/系统调用无上下文时为空，视作 ALL 不过滤） */
    @Autowired(required = false)
    private DataScopeHelper dataScopeHelper;

    private DataScopeHelper.Scope currentScope() {
        DataScopeHelper h = dataScopeHelper;
        return h == null ? null : h.current();
    }

    /** 实体键（类型 + 标识） */
    public record EntityKey(String type, String value) {
    }

    /** 定时重算（仅 web 进程；与手动重算互斥） */
    @Scheduled(fixedDelayString = "#{${audit.ueba.risk-refresh-seconds:300} * 1000}",
            initialDelayString = "#{${audit.ueba.risk-refresh-seconds:300} * 1000}")
    public void scheduledRecalc() {
        if (!props.isEnabled() || !RoleGuard.isWeb()) return;
        try {
            Map<String, Object> r = recalc();
            log.info("实体风险快照重算完成：entities={} calcTime={} durationMs={}",
                    r.get("entities"), r.get("calcTime"), r.get("durationMs"));
        } catch (Exception e) {
            log.warn("实体风险快照重算异常: {}", e.getMessage());
        }
    }

    /** 全量重算实体风险快照（同步、互斥），返回本次统计 */
    public synchronized Map<String, Object> recalc() {
        long t0 = System.nanoTime();
        LocalDateTime now = LocalDateTime.now().withNano(0);
        int windowHours = Math.max(1, props.getRiskWindowHours());
        LocalDateTime from = now.minusHours(windowHours);
        int limit = Math.max(100, props.getRiskMaxSignals());
        double halfLife = props.getHalfLifeHours();

        List<AlertEvent> alerts = nvl(alertEventMapper.selectRiskSignals(from, limit));
        List<IocHit> iocs = nvl(iocHitMapper.selectSince(from, limit));
        List<BehaviorAnomaly> anomalies = nvl(anomalyMapper.selectSince(from, limit));
        List<Map<String, Object>> responses = nvl(responseExecutionMapper.selectRiskSignals(from, limit));

        Map<EntityKey, List<RiskScoringService.Signal>> signals = new LinkedHashMap<>();
        Map<EntityKey, Map<EntityKey, Integer>> edges = new LinkedHashMap<>();

        // 1) 告警：按级别加权，实体为来源IP / 目的IP / 账号 / 主机+资产
        for (AlertEvent a : alerts) {
            if (a == null) continue;
            LocalDateTime time = a.getEventTime() != null ? a.getEventTime()
                    : (a.getCreateTime() != null ? a.getCreateTime() : now);
            int level = a.getThreatLevel() == null || a.getThreatLevel() < 1 ? 1 : Math.min(5, a.getThreatLevel());
            double raw = scoring.alertWeight(level);
            String detail = level + "级";
            addSignal(signals, IP, a.getSourceIp(), RiskScoringService.TYPE_ALERT, raw, time, detail);
            addSignal(signals, IP, a.getDestIp(), RiskScoringService.TYPE_ALERT, raw, time, detail);
            addSignal(signals, USER, a.getUserName(), RiskScoringService.TYPE_ALERT, raw, time, detail);
            addSignal(signals, HOST, a.getAssetName(), RiskScoringService.TYPE_ALERT, raw, time, detail);
            addSignal(signals, ASSET, a.getAssetName(), RiskScoringService.TYPE_ALERT, raw, time, detail);
            addRelation(edges, USER, a.getUserName(), HOST, a.getAssetName());
            addRelation(edges, HOST, a.getAssetName(), IP, a.getDestIp());
        }

        // 2) IOC 命中：15 + riskScore*0.25（上限 40）
        for (IocHit h : iocs) {
            if (h == null) continue;
            LocalDateTime time = h.getEventTime() != null ? h.getEventTime()
                    : (h.getCreateTime() != null ? h.getCreateTime() : now);
            double raw = scoring.iocRaw(h.getRiskScore());
            String detail = truncate((h.getIocType() == null ? "" : h.getIocType()) + " " + safe(h.getIocValue()), 60);
            addSignal(signals, IP, h.getSourceIp(), RiskScoringService.TYPE_IOC, raw, time, detail);
            addSignal(signals, IP, h.getDestIp(), RiskScoringService.TYPE_IOC, raw, time, detail);
            addSignal(signals, USER, h.getUserName(), RiskScoringService.TYPE_IOC, raw, time, detail);
            addSignal(signals, HOST, h.getHostName(), RiskScoringService.TYPE_IOC, raw, time, detail);
            addSignal(signals, ASSET, h.getHostName(), RiskScoringService.TYPE_IOC, raw, time, detail);
        }

        // 3) 行为异常：deviationScore * 0.3
        for (BehaviorAnomaly b : anomalies) {
            if (b == null) continue;
            LocalDateTime time = b.getEventTime() != null ? b.getEventTime()
                    : (b.getCreateTime() != null ? b.getCreateTime() : now);
            double raw = scoring.behaviorRaw(b.getDeviationScore());
            String detail = truncate(safe(b.getAnomalyType()) + "[" + safe(b.getDimension()) + "]", 60);
            String subjType = b.getSubjectType() == null ? "" : b.getSubjectType().trim().toUpperCase();
            if ("USER".equals(subjType)) {
                addSignal(signals, USER, b.getSubjectKey(), RiskScoringService.TYPE_BEHAVIOR, raw, time, detail);
            } else if ("ASSET".equals(subjType) || "HOST".equals(subjType)) {
                addSignal(signals, HOST, b.getSubjectKey(), RiskScoringService.TYPE_BEHAVIOR, raw, time, detail);
                addSignal(signals, ASSET, b.getSubjectKey(), RiskScoringService.TYPE_BEHAVIOR, raw, time, detail);
            } else if ("IP".equals(subjType)) {
                addSignal(signals, IP, b.getSubjectKey(), RiskScoringService.TYPE_BEHAVIOR, raw, time, detail);
            }
        }

        // 4) 响应动作：成功 8 / 未成功 4，实体取自关联告警
        for (Map<String, Object> r : responses) {
            if (r == null) continue;
            LocalDateTime time = toTime(r.get("createTime"));
            if (time == null) time = now;
            double raw = scoring.responseRaw(toInt(r.get("status")));
            String detail = truncate(safe(str(r.get("actionName"))), 60);
            String sip = str(r.get("sourceIp"));
            String dip = str(r.get("destIp"));
            String user = str(r.get("userName"));
            String asset = str(r.get("assetName"));
            addSignal(signals, IP, sip, RiskScoringService.TYPE_RESPONSE, raw, time, detail);
            addSignal(signals, IP, dip, RiskScoringService.TYPE_RESPONSE, raw, time, detail);
            addSignal(signals, USER, user, RiskScoringService.TYPE_RESPONSE, raw, time, detail);
            addSignal(signals, HOST, asset, RiskScoringService.TYPE_RESPONSE, raw, time, detail);
            addSignal(signals, ASSET, asset, RiskScoringService.TYPE_RESPONSE, raw, time, detail);
            addRelation(edges, USER, user, HOST, asset);
            addRelation(edges, HOST, asset, IP, dip);
        }

        // 5) 基础分
        Map<EntityKey, RiskScoringService.Score> scores = new LinkedHashMap<>();
        for (Map.Entry<EntityKey, List<RiskScoringService.Signal>> e : signals.entrySet()) {
            scores.put(e.getKey(), scoring.scoreEntity(e.getValue(), now, halfLife));
        }

        // 6) 风险传播（一跳）：源实体基础分 >= 阈值时向关系目标扩散，源本身不再接收二次传播
        int propagatedTargets = 0;
        if (props.isPropagationEnabled() && !edges.isEmpty()) {
            double factor = Math.max(0, props.getPropagationFactor());
            double minSource = Math.max(0, props.getPropagationMinSourceScore());
            double maxScore = Math.max(0, props.getPropagationMaxScore());
            int maxTargets = Math.max(0, props.getPropagationMaxTargets());

            // 固定基础分快照：传播只发生一跳，目标获得传播分后不再作为源继续扩散
            Map<EntityKey, Double> baseTotals = new LinkedHashMap<>();
            for (Map.Entry<EntityKey, RiskScoringService.Score> e : scores.entrySet()) {
                baseTotals.put(e.getKey(), e.getValue().getTotal());
            }
            List<EntityKey> sources = new ArrayList<>();
            for (Map.Entry<EntityKey, Double> e : baseTotals.entrySet()) {
                if (e.getValue() >= minSource && edges.containsKey(e.getKey())) {
                    sources.add(e.getKey());
                }
            }
            sources.sort(Comparator
                    .comparingDouble((EntityKey k) -> baseTotals.get(k)).reversed()
                    .thenComparing(EntityKey::type).thenComparing(EntityKey::value));

            Map<EntityKey, Double> propRaw = new LinkedHashMap<>();
            Map<EntityKey, List<String>> propSources = new LinkedHashMap<>();
            for (EntityKey src : sources) {
                Map<EntityKey, Integer> targets = edges.getOrDefault(src, Map.of());
                List<Map.Entry<EntityKey, Integer>> sorted = new ArrayList<>(targets.entrySet());
                sorted.sort(Map.Entry.<EntityKey, Integer>comparingByValue().reversed()
                        .thenComparing(x -> x.getKey().type())
                        .thenComparing(x -> x.getKey().value()));
                int n = 0;
                for (Map.Entry<EntityKey, Integer> t : sorted) {
                    if (n >= maxTargets) break;
                    EntityKey dst = t.getKey();
                    if (dst.equals(src)) continue;
                    double base = baseTotals.get(src);
                    double contrib = base * factor;
                    if (contrib <= 0) continue;
                    propRaw.merge(dst, contrib, Double::sum);
                    propSources.computeIfAbsent(dst, k -> new ArrayList<>())
                            .add(src.type() + ":" + src.value() + " 得分" + round1(base) + "×" + factor
                                    + "=" + round1(contrib));
                    n++;
                }
            }
            for (Map.Entry<EntityKey, Double> e : propRaw.entrySet()) {
                EntityKey dst = e.getKey();
                double raw = e.getValue();
                double capped = Math.min(maxScore, raw);
                if (capped <= 0) continue;
                RiskScoringService.Score sc = scores.computeIfAbsent(dst, k -> scoring.scoreEntity(List.of(), now, halfLife));
                scoring.addPropagation(sc, raw, capped, propSources.getOrDefault(dst, List.of()));
                propagatedTargets++;
            }
        }

        // 7) 组装快照（仅保留得分 > 0 的实体）并批量覆盖写
        List<EntityRiskSnapshot> snaps = new ArrayList<>();
        for (Map.Entry<EntityKey, RiskScoringService.Score> e : scores.entrySet()) {
            RiskScoringService.Score sc = e.getValue();
            if (sc.getTotal() <= 0) continue;
            snaps.add(buildSnapshot(e.getKey(), sc, now));
        }
        snaps.sort(Comparator.comparingInt(EntityRiskSnapshot::getRiskScore).reversed()
                .thenComparing(EntityRiskSnapshot::getEntityType)
                .thenComparing(EntityRiskSnapshot::getEntityValue));

        int written = 0;
        for (int i = 0; i < snaps.size(); i += BATCH) {
            List<EntityRiskSnapshot> chunk = snaps.subList(i, Math.min(snaps.size(), i + BATCH));
            snapshotMapper.batchUpsert(chunk);
            written += chunk.size();
        }
        snapshotMapper.deleteStale(now);

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("calcTime", now.toString());
        result.put("durationMs", (System.nanoTime() - t0) / 1_000_000);
        result.put("windowHours", windowHours);
        result.put("halfLifeHours", halfLife);
        Map<String, Object> scanned = new LinkedHashMap<>();
        scanned.put("alerts", alerts.size());
        scanned.put("iocs", iocs.size());
        scanned.put("anomalies", anomalies.size());
        scanned.put("responses", responses.size());
        result.put("scanned", scanned);
        Map<String, Object> truncated = new LinkedHashMap<>();
        truncated.put("alerts", alerts.size() >= limit);
        truncated.put("iocs", iocs.size() >= limit);
        truncated.put("anomalies", anomalies.size() >= limit);
        truncated.put("responses", responses.size() >= limit);
        result.put("truncated", truncated);
        result.put("entities", snaps.size());
        result.put("written", written);
        result.put("propagatedTargets", propagatedTargets);
        result.put("top", topBrief(snaps, 10));
        return result;
    }

    private EntityRiskSnapshot buildSnapshot(EntityKey key, RiskScoringService.Score sc, LocalDateTime now) {
        EntityRiskSnapshot s = new EntityRiskSnapshot();
        s.setId(IdGen.nextId());
        s.setEntityType(key.type());
        s.setEntityValue(key.value());
        int total = (int) Math.round(sc.getTotal());
        s.setRiskScore(Math.max(0, Math.min(100, total)));
        s.setRiskLevel(RiskScoringService.riskLevel(s.getRiskScore()));
        s.setAlertScore(sc.getAlertScore());
        s.setIocScore(sc.getIocScore());
        s.setBehaviorScore(sc.getBehaviorScore());
        s.setResponseScore(sc.getResponseScore());
        s.setPropagationScore(sc.getPropagationScore());
        s.setAlertCount(sc.getAlertCount());
        s.setIocCount(sc.getIocCount());
        s.setAnomalyCount(sc.getBehaviorCount());
        s.setResponseCount(sc.getResponseCount());
        s.setLastSignalTime(sc.getMaxSignalTime());
        s.setCalcTime(now);
        s.setCreateTime(now);
        s.setUpdateTime(now);
        s.setDeleted(0L);
        s.setFactorsJson(factorsJson(sc));
        return s;
    }

    private String factorsJson(RiskScoringService.Score sc) {
        try {
            Map<String, Object> doc = new LinkedHashMap<>();
            doc.put("halfLifeHours", props.getHalfLifeHours());
            doc.put("windowHours", props.getRiskWindowHours());
            Map<String, Object> weights = new LinkedHashMap<>();
            weights.put("alertByLevel", "1级=2,2级=6,3级=10,4级=16,5级=24");
            weights.put("ioc", "15+riskScore*0.25（上限40）");
            weights.put("behavior", "deviationScore*0.3");
            weights.put("response", "成功=8,未成功=4");
            weights.put("propagation", "源得分*" + props.getPropagationFactor()
                    + "（单目标上限" + props.getPropagationMaxScore() + "）");
            doc.put("weights", weights);
            doc.put("items", sc.getFactors());
            return JSON.writeValueAsString(doc);
        } catch (Exception e) {
            return "{}";
        }
    }

    private static List<Map<String, Object>> topBrief(List<EntityRiskSnapshot> snaps, int limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (int i = 0; i < snaps.size() && i < limit; i++) {
            EntityRiskSnapshot s = snaps.get(i);
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("entityType", s.getEntityType());
            m.put("entityValue", s.getEntityValue());
            m.put("riskScore", s.getRiskScore());
            m.put("riskLevel", s.getRiskLevel());
            out.add(m);
        }
        return out;
    }

    // ==================== 查询 ====================

    public PageResult<EntityRiskSnapshot> page(String entityType, Integer minScore, String keyword,
                                               long page, long size) {
        String type = normalizeType(entityType, true);
        Integer min = minScore == null ? null : Math.max(0, Math.min(100, minScore));
        String kw = keyword == null || keyword.isBlank() ? null : truncate(keyword.trim(), 64);
        long p = Math.max(1, page);
        long s = Math.max(1, Math.min(size, 200));
        DataScopeHelper.Scope scope = currentScope();
        List<EntityRiskSnapshot> list = nvl(scope == null
                ? snapshotMapper.selectPageRisk(type, min, kw, (p - 1) * s, s)
                : snapshotMapper.selectPageRiskScoped(type, min, kw, scope, (p - 1) * s, s));
        list.forEach(x -> x.setFactorsJson(null));
        long total = scope == null ? snapshotMapper.countPageRisk(type, min, kw)
                : snapshotMapper.countPageRiskScoped(type, min, kw, scope);
        return PageResult.of(list, total, p, s);
    }

    public List<EntityRiskSnapshot> top(String entityType, int limit) {
        String type = normalizeType(entityType, true);
        int n = Math.max(1, Math.min(limit, 50));
        DataScopeHelper.Scope scope = currentScope();
        List<EntityRiskSnapshot> list = nvl(scope == null
                ? snapshotMapper.selectTopRisk(type, n)
                : snapshotMapper.selectTopRiskScoped(type, n, scope));
        list.forEach(x -> x.setFactorsJson(null));
        return list;
    }

    /** 实体风险详情：快照 + 解析后的因子明细 */
    public Map<String, Object> detail(String entityType, String entityValue) {
        String type = normalizeType(entityType, false);
        if (entityValue == null || entityValue.isBlank()) {
            throw new IllegalArgumentException("entityValue 不能为空");
        }
        EntityRiskSnapshot snap = snapshotMapper.selectByEntity(type, truncate(entityValue.trim(), 128));
        if (snap == null) return null;
        if (!visible(snap, currentScope())) return null;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("snapshot", snap);
        Object explain;
        try {
            explain = snap.getFactorsJson() == null || snap.getFactorsJson().isBlank()
                    ? Map.of("items", List.of()) : JSON.readValue(snap.getFactorsJson(), Map.class);
        } catch (Exception e) {
            explain = Map.of("items", List.of());
        }
        m.put("explain", explain);
        return m;
    }

    /** G4 单条快照可见性：SELF 仅本人 USER 实体；NODE 无归属列默认拒绝（showUnassigned 放行） */
    private static boolean visible(EntityRiskSnapshot snap, DataScopeHelper.Scope scope) {
        if (scope == null) return true;
        if ("SELF".equals(scope.mode())) {
            return "USER".equals(snap.getEntityType()) && scope.username() != null
                    && scope.username().equals(snap.getEntityValue());
        }
        return scope.showUnassigned();
    }

    /** 风险总览 */
    public Map<String, Object> summary() {
        DataScopeHelper.Scope scope = currentScope();
        Map<String, Object> raw = scope == null ? snapshotMapper.summary() : snapshotMapper.summaryScoped(scope);
        if (raw == null) raw = Map.of();
        long total = longVal(raw.get("total"));
        long critical = longVal(raw.get("critical"));
        long high = longVal(raw.get("high"));
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("total", total);
        m.put("critical", critical);
        m.put("high", high);
        m.put("highAndAbove", critical + high);
        m.put("medium", longVal(raw.get("medium")));
        m.put("low", longVal(raw.get("low")));
        m.put("avgScore", doubleVal(raw.get("avgScore")));
        m.put("maxScore", longVal(raw.get("maxScore")));
        List<Map<String, Object>> byType = scope == null ? snapshotMapper.countByType() : snapshotMapper.countByTypeScoped(scope);
        m.put("byType", byType == null ? List.of() : byType);
        EntityRiskSnapshot latest = snapshotMapper.selectLatestCalc();
        m.put("lastCalcTime", latest == null || latest.getCalcTime() == null ? null : latest.getCalcTime().toString());
        Map<String, Object> cfg = new LinkedHashMap<>();
        cfg.put("enabled", props.isEnabled());
        cfg.put("windowHours", props.getRiskWindowHours());
        cfg.put("halfLifeHours", props.getHalfLifeHours());
        cfg.put("propagationEnabled", props.isPropagationEnabled());
        cfg.put("propagationFactor", props.getPropagationFactor());
        cfg.put("propagationMinSourceScore", props.getPropagationMinSourceScore());
        cfg.put("propagationMaxScore", props.getPropagationMaxScore());
        cfg.put("propagationMaxTargets", props.getPropagationMaxTargets());
        m.put("config", cfg);
        return m;
    }

    // ==================== 内部工具 ====================

    private static String normalizeType(String entityType, boolean allowNull) {
        if (entityType == null || entityType.isBlank()) {
            if (allowNull) return null;
            throw new IllegalArgumentException("entityType 仅支持 USER/HOST/IP/ASSET");
        }
        String t = entityType.trim().toUpperCase();
        if (!ENTITY_TYPES.contains(t)) {
            throw new IllegalArgumentException("entityType 仅支持 USER/HOST/IP/ASSET");
        }
        return t;
    }

    private static void addSignal(Map<EntityKey, List<RiskScoringService.Signal>> map,
                                  String type, String value, String signalType, double raw,
                                  LocalDateTime time, String detail) {
        String v = normalizeValue(value);
        if (v == null) return;
        map.computeIfAbsent(new EntityKey(type, v), k -> new ArrayList<>())
                .add(new RiskScoringService.Signal(type, v, signalType, raw, time, detail));
    }

    private static void addRelation(Map<EntityKey, Map<EntityKey, Integer>> edges,
                                    String srcType, String srcValue, String dstType, String dstValue) {
        String s = normalizeValue(srcValue);
        String d = normalizeValue(dstValue);
        if (s == null || d == null) return;
        EntityKey from = new EntityKey(srcType, s);
        EntityKey to = new EntityKey(dstType, d);
        if (from.equals(to)) return;
        edges.computeIfAbsent(from, k -> new LinkedHashMap<>()).merge(to, 1, Integer::sum);
    }

    private static String normalizeValue(String value) {
        if (value == null) return null;
        String v = value.trim();
        if (v.isEmpty()) return null;
        return v.length() > 128 ? v.substring(0, 128) : v;
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }

    private static String str(Object o) {
        return o == null ? null : String.valueOf(o);
    }

    private static Integer toInt(Object o) {
        if (o == null) return null;
        if (o instanceof Number n) return n.intValue();
        try {
            return Integer.parseInt(String.valueOf(o).trim());
        } catch (Exception e) {
            return null;
        }
    }

    private static LocalDateTime toTime(Object o) {
        if (o == null) return null;
        if (o instanceof LocalDateTime t) return t;
        if (o instanceof java.sql.Timestamp ts) return ts.toLocalDateTime();
        if (o instanceof java.util.Date d) return new java.sql.Timestamp(d.getTime()).toLocalDateTime();
        String s = String.valueOf(o).trim();
        try {
            if (s.length() >= 19) return LocalDateTime.parse(s.substring(0, 19).replace(' ', 'T'));
        } catch (Exception ignored) {
            // 解析失败由调用方回退 now
        }
        return null;
    }

    private static long longVal(Object o) {
        if (o == null) return 0L;
        if (o instanceof Number n) return n.longValue();
        try {
            return Long.parseLong(String.valueOf(o).trim());
        } catch (Exception e) {
            return 0L;
        }
    }

    private static double doubleVal(Object o) {
        if (o == null) return 0d;
        if (o instanceof Number n) return n.doubleValue();
        try {
            return Double.parseDouble(String.valueOf(o).trim());
        } catch (Exception e) {
            return 0d;
        }
    }

    private static double round1(double v) {
        return Math.round(v * 10.0) / 10.0;
    }

    private static String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max);
    }

    private static <T> List<T> nvl(List<T> list) {
        return list == null ? List.of() : list;
    }
}
