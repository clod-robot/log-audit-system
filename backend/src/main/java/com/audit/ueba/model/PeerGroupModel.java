package com.audit.ueba.model;

import com.audit.analyze.DetectionQueryCache;
import com.audit.entity.AuditLog;
import com.audit.entity.UebaModelState;
import com.audit.mapper.AuditLogMapper;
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
 * Peer Group 同伴组对比模型。
 * <p>训练：统计训练窗内每个用户「日均操作条数」，再对所有活跃用户（样本天数 ≥ minDaysPerUser）求均值与标准差，
 * 作为同伴组基线写入状态（GROUP / ALL_USERS / daily_count）。</p>
 * <p>检测：新日志到达时取该用户近 24h 操作条数，与同伴组基线比较：
 * z = (count - mean) / std，当 count ≥ minDailyCount 且 z > zThreshold 时产出信号。</p>
 * <p>冷启动：活跃用户数 &lt; minUsers 或方差为 0 时不产出信号。</p>
 */
@Component
@RequiredArgsConstructor
public class PeerGroupModel implements BehaviorModel {

    public static final String CODE = "PEER_GROUP";
    public static final String FEATURE = "daily_count";

    private final UebaMapper uebaMapper;
    private final AuditLogMapper auditLogMapper;
    private final UebaModelStateMapper stateMapper;
    /** OPT-C4：UEBA 状态 / 计数短 TTL 缓存 */
    private final DetectionQueryCache queryCache;

    @Override
    public String code() {
        return CODE;
    }

    @Override
    public String name() {
        return "Peer Group 同伴组对比";
    }

    @Override
    public String type() {
        return CODE;
    }

    @Override
    public Map<String, Object> defaultParams() {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("minDaysPerUser", 3);
        p.put("minUsers", 20);
        p.put("zThreshold", 3.0);
        p.put("minDailyCount", 10);
        p.put("scoreBase", 60);
        p.put("scoreSlope", 8);
        p.put("windowHours", 24);
        return p;
    }

    @Override
    public TrainResult train(LocalDateTime from, LocalDateTime to, Map<String, Object> params) {
        int minDays = Math.max(1, Params.integer(params, "minDaysPerUser", 3));
        int minUsers = Math.max(2, Params.integer(params, "minUsers", 20));
        List<Map<String, Object>> rows = uebaMapper.userDailyCounts(from, to);
        if (rows == null) rows = List.of();

        // 用户 -> [天数, 总条数]
        Map<String, long[]> agg = new LinkedHashMap<>();
        for (Map<String, Object> r : rows) {
            String user = str(r.get("k"));
            Long c = toLong(r.get("c"));
            if (user == null || user.isBlank() || c == null || c <= 0) continue;
            long[] acc = agg.computeIfAbsent(user, x -> new long[2]);
            acc[0] += 1;
            acc[1] += c;
        }
        List<Double> avgs = new ArrayList<>();
        for (long[] acc : agg.values()) {
            if (acc[0] >= minDays) avgs.add(acc[1] / (double) acc[0]);
        }
        int users = avgs.size();
        boolean ready = users >= minUsers;
        double mean = 0;
        double std = 0;
        if (users > 0) {
            mean = avgs.stream().mapToDouble(Double::doubleValue).average().orElse(0);
            double m = mean;
            double var = avgs.stream().mapToDouble(v -> (v - m) * (v - m)).average().orElse(0);
            std = Math.sqrt(var);
        }
        List<UebaModelState> states = new ArrayList<>();
        if (users > 0) {
            states.add(UebaStates.of(CODE, "GROUP", "ALL_USERS", FEATURE, "",
                    mean, std * std, (long) users, null, to));
        }
        String remark = ready ? ("活跃用户 " + users + " 个，同伴组均值 " + round2(mean) + " ± " + round2(std))
                : ("冷启动：满足样本天数的活跃用户 " + users + " < minUsers " + minUsers
                + " 或无可比用户（不足则不产出信号）");
        return new TrainResult(states, users, ready && std > 0.0001, remark);
    }

    @Override
    public List<BehaviorSignal> detect(AuditLog log, Map<String, Object> params) {
        if (log == null) return List.of();
        String user = log.getUserName();
        if (user == null || user.isBlank()) return List.of();
        int minUsers = Math.max(2, Params.integer(params, "minUsers", 20));
        int minDailyCount = Math.max(1, Params.integer(params, "minDailyCount", 10));
        double zThreshold = Params.num(params, "zThreshold", 3.0);
        int windowHours = clampInt(Params.integer(params, "windowHours", 24), 1, 168);

        UebaModelState st = queryCache.get(DetectionQueryCache.Kind.UEBA_STATE, "PEER_GROUP|GROUP|ALL_USERS|" + FEATURE,
                () -> stateMapper.selectOne(CODE, "GROUP", "ALL_USERS", FEATURE, ""));
        if (st == null || st.getStatMean() == null || st.getStatVar() == null) return List.of();
        long users = st.getSampleCount() == null ? 0 : st.getSampleCount();
        if (users < minUsers) return List.of();
        double mean = st.getStatMean();
        double std = Math.sqrt(Math.max(0, st.getStatVar()));
        if (std <= 0.0001) return List.of();

        LocalDateTime time = log.getLogTime() == null ? LocalDateTime.now() : log.getLogTime();
        long count = queryCache.get(DetectionQueryCache.Kind.COUNT, "ueba-pg|" + user + '|' + windowHours,
                () -> auditLogMapper.countByUserSince(user, time.minusHours(windowHours)));
        double z = (count - mean) / std;
        if (count < minDailyCount || z <= zThreshold) return List.of();

        int score = (int) Math.round(Params.num(params, "scoreBase", 60)
                + (z - zThreshold) * Params.num(params, "scoreSlope", 8));
        score = Math.max(1, Math.min(100, score));

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("model", CODE);
        detail.put("user", user);
        detail.put("count", count);
        detail.put("windowHours", windowHours);
        detail.put("peerMean", round2(mean));
        detail.put("peerStd", round2(std));
        detail.put("peerUsers", users);
        detail.put("z", round2(z));
        detail.put("threshold", zThreshold);

        return List.of(new BehaviorSignal(CODE, "USER", user, "同伴组偏离-操作量", score,
                "近 " + windowHours + "h " + count + " 条",
                String.format("同伴组均值 %.1f ± %.1f（%d 用户）", mean, std, users), detail));
    }

    private static double round2(double v) {
        return Math.round(v * 100.0) / 100.0;
    }

    private static int clampInt(int v, int lo, int hi) {
        return Math.max(lo, Math.min(hi, v));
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
