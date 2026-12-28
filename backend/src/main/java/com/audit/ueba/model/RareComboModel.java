package com.audit.ueba.model;

import com.audit.analyze.DetectionQueryCache;
import com.audit.entity.AuditLog;
import com.audit.entity.UebaModelState;
import com.audit.mapper.UebaMapper;
import com.audit.mapper.UebaModelStateMapper;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 稀有进程 / 端口组合模型。
 * <p>训练：按「主机 × 进程名（extra_json.process / processName / process_name / image，缺失回退 event_name）」
 * 与「主机 × 目的端口」统计历史出现次数，主机总量写入 stat_var，出现次数写入 stat_mean。</p>
 * <p>稀有判定：主机总量 ≥ minHostTotal，且出现次数 ≤ rareMaxCount，且占比 = 次数 / 主机总量 &lt; rareRatio。</p>
 * <p>检测：仅对已建模主机生效（状态表中存在该主机任一状态），
 * 进程/端口在该主机历史状态中不存在或满足稀有判定时产出信号。</p>
 */
@Component
@RequiredArgsConstructor
public class RareComboModel implements BehaviorModel {

    public static final String CODE = "RARE_COMBO";
    public static final String FEATURE_PROCESS = "PROCESS";
    public static final String FEATURE_PORT = "PORT";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {
    };

    private final UebaMapper uebaMapper;
    private final UebaModelStateMapper stateMapper;
    /** OPT-C4：UEBA 状态短 TTL 缓存 */
    private final DetectionQueryCache queryCache;

    @Override
    public String code() {
        return CODE;
    }

    @Override
    public String name() {
        return "稀有进程/端口组合";
    }

    @Override
    public String type() {
        return CODE;
    }

    @Override
    public Map<String, Object> defaultParams() {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("rareMaxCount", 5);
        p.put("rareRatio", 0.005);
        p.put("minHostTotal", 50);
        p.put("minStates", 20);
        p.put("processScore", 55);
        p.put("portScore", 50);
        return p;
    }

    @Override
    public TrainResult train(LocalDateTime from, LocalDateTime to, Map<String, Object> params) {
        int minStates = Math.max(1, Params.integer(params, "minStates", 20));
        List<UebaModelState> states = new ArrayList<>();
        states.addAll(group(uebaMapper.hostProcessCounts(from, to), FEATURE_PROCESS, to));
        states.addAll(group(uebaMapper.hostPortCounts(from, to), FEATURE_PORT, to));
        boolean ready = states.size() >= minStates;
        String remark = ready ? ("已建模主机组合 " + states.size() + " 条（进程 + 端口）")
                : ("冷启动：组合状态 " + states.size() + " < minStates " + minStates + "，不产出信号");
        return new TrainResult(states, states.size(), ready, remark);
    }

    private List<UebaModelState> group(List<Map<String, Object>> rows, String feature, LocalDateTime to) {
        if (rows == null || rows.isEmpty()) return List.of();
        // 主机 -> 总量；同时收集 (host, item, count)
        Map<String, Long> totals = new LinkedHashMap<>();
        List<String[]> items = new ArrayList<>();
        List<Long> counts = new ArrayList<>();
        for (Map<String, Object> r : rows) {
            String host = str(r.get("a"));
            String item = str(r.get("b"));
            Long c = toLong(r.get("c"));
            if (host == null || host.isBlank() || item == null || item.isBlank() || c == null) continue;
            totals.merge(host, c, Long::sum);
            items.add(new String[]{host, item});
            counts.add(c);
        }
        List<UebaModelState> out = new ArrayList<>();
        for (int i = 0; i < items.size(); i++) {
            String host = items.get(i)[0];
            String item = items.get(i)[1];
            long c = counts.get(i);
            long total = totals.getOrDefault(host, c);
            out.add(UebaStates.of(CODE, "HOST", host, feature, item,
                    (double) c, (double) total, c, null, to));
        }
        return out;
    }

    @Override
    public List<BehaviorSignal> detect(AuditLog log, Map<String, Object> params) {
        if (log == null) return List.of();
        String host = log.getHostName();
        if (host == null || host.isBlank()) return List.of();
        host = UebaStates.trunc(host, 128);
        final String cachedHost = host;
        // 仅对已建模主机生效：新主机/无历史的主机不产出信号
        long modeled = queryCache.get(DetectionQueryCache.Kind.UEBA_STATE, "RARE_COMBO|cnt|HOST|" + cachedHost,
                () -> stateMapper.countByEntity(CODE, "HOST", cachedHost));
        if (modeled <= 0) return List.of();
        LocalDateTime time = log.getLogTime() == null ? LocalDateTime.now() : log.getLogTime();

        List<BehaviorSignal> signals = new ArrayList<>();
        String process = extractProcess(log);
        if (process != null && !process.isBlank()) {
            BehaviorSignal sig = check(host, FEATURE_PROCESS, process, "稀有进程组合",
                    (int) Math.round(Params.num(params, "processScore", 55)), params, time, "进程");
            if (sig != null) signals.add(sig);
        }
        if (log.getDestPort() != null) {
            BehaviorSignal sig = check(host, FEATURE_PORT, String.valueOf(log.getDestPort()), "稀有端口组合",
                    (int) Math.round(Params.num(params, "portScore", 50)), params, time, "端口");
            if (sig != null) signals.add(sig);
        }
        return signals;
    }

    private BehaviorSignal check(String host, String feature, String item, String anomalyType, int score,
                                 Map<String, Object> params, LocalDateTime time, String label) {
        String key = UebaStates.trunc(item, 128);
        int rareMaxCount = Math.max(1, Params.integer(params, "rareMaxCount", 5));
        double rareRatio = Params.num(params, "rareRatio", 0.005);
        int minHostTotal = Math.max(1, Params.integer(params, "minHostTotal", 50));

        UebaModelState st = queryCache.get(DetectionQueryCache.Kind.UEBA_STATE, "RARE_COMBO|" + host + '|' + feature + '|' + key,
                () -> stateMapper.selectOne(CODE, "HOST", host, feature, key));
        boolean rare;
        String expected;
        Double count = null;
        Double total = null;
        if (st == null) {
            rare = true;
            expected = "该主机历史基线未见此" + label;
        } else {
            count = st.getStatMean();
            total = st.getStatVar();
            if (count == null || total == null || total <= 0) return null;
            double ratio = count / total;
            rare = total >= minHostTotal && count <= rareMaxCount && ratio < rareRatio;
            expected = String.format("历史出现 %d 次 / 该主机共 %d 条（占比 %.4f%%）",
                    count.longValue(), total.longValue(), ratio * 100);
        }
        if (!rare) return null;
        int sc = Math.max(1, Math.min(100, score));

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("model", CODE);
        detail.put("host", host);
        detail.put("feature", feature);
        detail.put("item", item);
        detail.put("rare", true);
        detail.put("historyCount", count);
        detail.put("hostTotal", total);
        detail.put("rareMaxCount", rareMaxCount);
        detail.put("rareRatio", rareRatio);
        detail.put("minHostTotal", minHostTotal);
        detail.put("observedAt", time.toString());

        return new BehaviorSignal(CODE, "ASSET", host, anomalyType, sc,
                host + " / " + item, expected, detail);
    }

    /** 进程名提取：extra_json 的 process / processName / process_name / image，缺失回退 eventName */
    private String extractProcess(AuditLog log) {
        String extra = log.getExtraJson();
        if (extra != null && !extra.isBlank()) {
            try {
                Map<String, Object> m = JSON.readValue(extra, MAP_TYPE);
                if (m != null) {
                    for (String k : new String[]{"process", "processName", "process_name", "image"}) {
                        Object v = m.get(k);
                        if (v != null && !String.valueOf(v).isBlank()) return String.valueOf(v).trim();
                    }
                }
            } catch (Exception ignored) {
                // 非法 JSON 忽略，回退 eventName
            }
        }
        String ev = log.getEventName();
        return ev == null || ev.isBlank() ? null : ev.trim();
    }

    private static String str(Object o) {
        return o == null ? null : String.valueOf(o);
    }

    private static Long toLong(Object o) {
        if (o == null) return null;
        if (o instanceof Number n) return n.longValue();
        try {
            return Long.parseLong(String.valueOf(o).trim());
        } catch (Exception e) {
            return null;
        }
    }
}
