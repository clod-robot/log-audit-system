package com.audit.ueba.model;

import com.audit.analyze.DetectionQueryCache;
import com.audit.entity.AuditLog;
import com.audit.entity.UebaModelState;
import com.audit.mapper.UebaMapper;
import com.audit.mapper.UebaModelStateMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * First-Seen 首次出现关系模型。
 * <p>训练：统计训练窗内「用户 → 主机」「用户 → 来源 IP」的出现关系及首次时间，写入状态
 * （USER / 用户 / LOGIN_HOST|LOGIN_IP / 主机或IP）。</p>
 * <p>检测：新日志的 (用户, 主机) 或 (用户, 来源IP) 在状态中不存在时产出信号，并在线写入一条状态，
 * 使同一新关系后续不再重复触发（模型在下次训练时按全量窗口重建）。</p>
 * <p>冷启动：训练出的关系对少于 minPairs（或服务级样本量不足）时不产出信号，避免首日全量告警。</p>
 */
@Component
@RequiredArgsConstructor
public class FirstSeenModel implements BehaviorModel {

    public static final String CODE = "FIRST_SEEN";
    public static final String FEATURE_HOST = "LOGIN_HOST";
    public static final String FEATURE_IP = "LOGIN_IP";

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
        return "首次出现关系（用户-主机 / 用户-来源IP）";
    }

    @Override
    public String type() {
        return CODE;
    }

    @Override
    public Map<String, Object> defaultParams() {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("minPairs", 20);
        p.put("hostScore", 65);
        p.put("ipScore", 60);
        return p;
    }

    @Override
    public TrainResult train(LocalDateTime from, LocalDateTime to, Map<String, Object> params) {
        int minPairs = Math.max(1, Params.integer(params, "minPairs", 20));
        List<UebaModelState> states = new ArrayList<>();
        states.addAll(pairStates(uebaMapper.userHostPairs(from, to), FEATURE_HOST, to));
        states.addAll(pairStates(uebaMapper.userIpPairs(from, to), FEATURE_IP, to));
        boolean ready = states.size() >= minPairs;
        String remark = ready ? ("已建模关系对 " + states.size() + " 条（用户-主机 / 用户-来源IP）")
                : ("冷启动：关系对 " + states.size() + " < minPairs " + minPairs + "，不产出信号");
        return new TrainResult(states, states.size(), ready, remark);
    }

    private List<UebaModelState> pairStates(List<Map<String, Object>> rows, String feature, LocalDateTime to) {
        List<UebaModelState> out = new ArrayList<>();
        if (rows == null) return out;
        for (Map<String, Object> r : rows) {
            String a = str(r.get("a"));
            String b = str(r.get("b"));
            Long c = toLong(r.get("c"));
            if (a == null || a.isBlank() || b == null || b.isBlank()) continue;
            LocalDateTime first = toTime(r.get("first_time"));
            out.add(UebaStates.of(CODE, "USER", a, feature, b,
                    c == null ? 1.0 : c.doubleValue(), 0.0, c == null ? 1L : c,
                    "{\"firstTime\":\"" + (first == null ? to : first) + "\"}", first == null ? to : first));
        }
        return out;
    }

    @Override
    public List<BehaviorSignal> detect(AuditLog log, Map<String, Object> params) {
        if (log == null) return List.of();
        String user = log.getUserName();
        if (user == null || user.isBlank()) return List.of();
        LocalDateTime time = log.getLogTime() == null ? LocalDateTime.now() : log.getLogTime();
        int hostScore = clampScore((int) Math.round(Params.num(params, "hostScore", 65)));
        int ipScore = clampScore((int) Math.round(Params.num(params, "ipScore", 60)));

        List<BehaviorSignal> signals = new ArrayList<>();
        String host = log.getHostName();
        if (host != null && !host.isBlank()) {
            BehaviorSignal sig = checkAndLearn(user, host, FEATURE_HOST, "首次登录主机", hostScore,
                    "该用户历史基线未见此主机", "host", time);
            if (sig != null) signals.add(sig);
        }
        String ip = log.getSourceIp();
        if (ip != null && !ip.isBlank()) {
            BehaviorSignal sig = checkAndLearn(user, ip, FEATURE_IP, "首次使用来源IP", ipScore,
                    "该用户历史基线未见此来源IP", "sourceIp", time);
            if (sig != null) signals.add(sig);
        }
        return signals;
    }

    private BehaviorSignal checkAndLearn(String user, String bucket, String feature, String anomalyType,
                                         int score, String expected, String fieldName, LocalDateTime time) {
        String key = UebaStates.trunc(bucket, 128);
        String cacheKey = "FIRST_SEEN|USER|" + user + '|' + feature + '|' + key;
        UebaModelState st = queryCache.get(DetectionQueryCache.Kind.UEBA_STATE, cacheKey,
                () -> stateMapper.selectOne(CODE, "USER", user, feature, key));
        if (st != null) return null;
        // 在线学习：记录该新关系，后续不再重复触发
        UebaModelState learned = UebaStates.of(CODE, "USER", user, feature, key,
                1.0, 0.0, 1L, "{\"firstTime\":\"" + time + "\",\"online\":true}", time);
        stateMapper.batchUpsert(List.of(learned));
        // 在线学习写入了该关系：立即失效空值缓存，避免 TTL 内同关系再次被判首次
        queryCache.invalidate(DetectionQueryCache.Kind.UEBA_STATE, cacheKey);

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("model", CODE);
        detail.put("user", user);
        detail.put(fieldName, bucket);
        detail.put("pairType", feature);
        detail.put("firstSeen", true);
        detail.put("observedAt", time.toString());
        return new BehaviorSignal(CODE, "USER", user, anomalyType, score,
                fieldName.equals("host") ? ("主机 " + bucket) : ("来源IP " + bucket), expected, detail);
    }

    private static int clampScore(int v) {
        return Math.max(1, Math.min(100, v));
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

    private static LocalDateTime toTime(Object o) {
        if (o == null) return null;
        if (o instanceof LocalDateTime t) return t;
        if (o instanceof java.sql.Timestamp ts) return ts.toLocalDateTime();
        String s = String.valueOf(o).trim();
        try {
            if (s.length() >= 19) return LocalDateTime.parse(s.substring(0, 19).replace(' ', 'T'));
        } catch (Exception ignored) {
        }
        return null;
    }
}
