package com.audit.ueba.model;

import com.audit.analyze.DetectionQueryCache;
import com.audit.entity.AuditLog;
import com.audit.entity.UebaModelState;
import com.audit.mapper.AuditLogMapper;
import com.audit.mapper.UebaMapper;
import com.audit.mapper.UebaModelStateMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * 时序季节基线（EWMA）模型。
 * <p>训练：按「用户 × 一天中的小时(0-23)」统计每日操作量，按日期升序做 EWMA
 * （均值 mean_t = mean_{t-1} + α·(x - mean_{t-1})，方差 var_t = (1-α)·(var_{t-1} + α·(x - mean_{t-1})²)），
 * 每个桶写一条状态（USER / 用户 / hourly_count / 小时）。</p>
 * <p>检测：取该用户当前小时的操作量，与该小时的 EWMA 基线与标准差对比，
 * z = (value - mean) / std，value ≥ minCount 且 z > zThreshold 时产出信号；
 * std 下限平滑为 max(1.0, mean × 0.1)，避免常量基线下方差为 0 放大 z。</p>
 */
@Component
@RequiredArgsConstructor
public class SeasonalEwmaModel implements BehaviorModel {

    public static final String CODE = "SEASONAL_EWMA";
    public static final String FEATURE = "hourly_count";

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
        return "时序季节基线(EWMA)";
    }

    @Override
    public String type() {
        return CODE;
    }

    @Override
    public Map<String, Object> defaultParams() {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("alpha", 0.3);
        p.put("minSamples", 7);
        p.put("zThreshold", 3.0);
        p.put("minCount", 3);
        p.put("scoreBase", 60);
        p.put("scoreSlope", 8);
        return p;
    }

    @Override
    public TrainResult train(LocalDateTime from, LocalDateTime to, Map<String, Object> params) {
        double alpha = Params.num(params, "alpha", 0.3);
        if (alpha <= 0 || alpha >= 1) alpha = 0.3;
        int minSamples = Math.max(2, Params.integer(params, "minSamples", 7));
        List<Map<String, Object>> rows = uebaMapper.userHourlyDailyCounts(from, to);
        if (rows == null) rows = List.of();

        // key = user \u0001 hour -> (date -> count)
        Map<String, TreeMap<String, Long>> series = new LinkedHashMap<>();
        Map<String, String[]> keys = new LinkedHashMap<>();
        for (Map<String, Object> r : rows) {
            String user = str(r.get("k"));
            Integer hour = toInt(r.get("h"));
            String day = dateKey(r.get("d"));
            Long c = toLong(r.get("c"));
            if (user == null || user.isBlank() || hour == null || hour < 0 || hour > 23 || day == null || c == null) {
                continue;
            }
            String k = user + "\u0001" + hour;
            keys.putIfAbsent(k, new String[]{user, String.valueOf(hour)});
            series.computeIfAbsent(k, x -> new TreeMap<>()).put(day, c);
        }

        List<UebaModelState> states = new ArrayList<>();
        long enoughBuckets = 0;
        for (Map.Entry<String, TreeMap<String, Long>> e : series.entrySet()) {
            String[] uk = keys.get(e.getKey());
            List<Long> xs = new ArrayList<>(e.getValue().values());
            if (xs.isEmpty()) continue;
            double mean = xs.get(0);
            double var = 0;
            int n = 1;
            for (int i = 1; i < xs.size(); i++) {
                double x = xs.get(i);
                double diff = x - mean;
                mean = mean + alpha * diff;
                var = (1 - alpha) * (var + alpha * diff * diff);
                n++;
            }
            states.add(UebaStates.of(CODE, "USER", uk[0], FEATURE, uk[1], mean, Math.max(0, var),
                    (long) n, null, to));
            if (n >= minSamples) enoughBuckets++;
        }
        boolean ready = enoughBuckets > 0;
        String remark = ready ? ("用户小时桶 " + states.size() + " 个，其中样本充足 " + enoughBuckets + " 个（α=" + alpha + "）")
                : ("冷启动：无小时桶达到最小样本天数 " + minSamples + "，不产出信号");
        return new TrainResult(states, states.size(), ready, remark);
    }

    @Override
    public List<BehaviorSignal> detect(AuditLog log, Map<String, Object> params) {
        if (log == null) return List.of();
        String user = log.getUserName();
        if (user == null || user.isBlank()) return List.of();
        LocalDateTime time = log.getLogTime() == null ? LocalDateTime.now() : log.getLogTime();
        int hour = time.getHour();
        int minSamples = Math.max(2, Params.integer(params, "minSamples", 7));
        double zThreshold = Params.num(params, "zThreshold", 3.0);
        int minCount = Math.max(1, Params.integer(params, "minCount", 3));
        double alpha = Params.num(params, "alpha", 0.3);

        UebaModelState st = queryCache.get(DetectionQueryCache.Kind.UEBA_STATE, "SEASONAL_EWMA|USER|" + user + '|' + FEATURE + '|' + hour,
                () -> stateMapper.selectOne(CODE, "USER", user, FEATURE, String.valueOf(hour)));
        if (st == null || st.getStatMean() == null || st.getSampleCount() == null
                || st.getSampleCount() < minSamples) {
            return List.of();
        }
        double mean = st.getStatMean();
        double rawStd = Math.sqrt(Math.max(0, st.getStatVar() == null ? 0 : st.getStatVar()));
        double std = Math.max(rawStd, Math.max(1.0, mean * 0.1));

        long value = queryCache.get(DetectionQueryCache.Kind.COUNT, "ueba-ewma|" + user + '|' + hour,
                () -> auditLogMapper.countByUserSince(user, time.truncatedTo(ChronoUnit.HOURS)));
        double z = (value - mean) / std;
        if (value < minCount || z <= zThreshold) return List.of();

        int score = (int) Math.round(Params.num(params, "scoreBase", 60)
                + (z - zThreshold) * Params.num(params, "scoreSlope", 8));
        score = Math.max(1, Math.min(100, score));

        Map<String, Object> detail = new LinkedHashMap<>();
        detail.put("model", CODE);
        detail.put("user", user);
        detail.put("hour", hour);
        detail.put("value", value);
        detail.put("ewmaMean", round2(mean));
        detail.put("std", round2(std));
        detail.put("z", round2(z));
        detail.put("alpha", alpha);
        detail.put("samples", st.getSampleCount());
        detail.put("threshold", zThreshold);

        return List.of(new BehaviorSignal(CODE, "USER", user, "时序基线偏离-小时操作量", score,
                "小时 " + hour + " 点 " + value + " 条",
                String.format("EWMA 均值 %.1f ± %.1f（α=%.2f，样本 %d 天）", mean, std, alpha, st.getSampleCount()),
                detail));
    }

    private static double round2(double v) {
        return Math.round(v * 100.0) / 100.0;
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

    private static Long toLong(Object o) {
        if (o == null) return null;
        if (o instanceof Number n) return n.longValue();
        try {
            return Long.parseLong(String.valueOf(o).trim());
        } catch (Exception e) {
            return null;
        }
    }

    /** 日期键：兼容 LocalDate / java.sql.Date / java.util.Date / 字符串（取前 10 位 yyyy-MM-dd） */
    private static String dateKey(Object o) {
        if (o == null) return null;
        if (o instanceof LocalDate ld) return ld.toString();
        if (o instanceof java.sql.Date sd) return sd.toLocalDate().toString();
        if (o instanceof java.util.Date d) return new java.sql.Date(d.getTime()).toLocalDate().toString();
        String s = String.valueOf(o).trim();
        return s.length() >= 10 ? s.substring(0, 10) : s;
    }
}
