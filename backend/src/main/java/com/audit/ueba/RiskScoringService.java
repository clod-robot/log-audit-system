package com.audit.ueba;

import lombok.Data;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 实体风险评分（R3）：可解释、带时间衰减。
 *
 * <p>因子与权重（单条信号原始分）：</p>
 * <ul>
 *   <li>ALERT 告警：按威胁级别加权 1级=2、2级=6、3级=10、4级=16、5级=24（未知级别按 1 级）</li>
 *   <li>IOC 威胁情报命中：15 + riskScore × 0.25，上限 40</li>
 *   <li>BEHAVIOR 行为异常：deviationScore × 0.3</li>
 *   <li>RESPONSE 响应动作：成功 8 / 未成功 4</li>
 *   <li>PROPAGATION 风险传播：源实体得分 × propagationFactor，单目标上限见配置</li>
 * </ul>
 * <p>每条信号衰减权重 = 0.5 ^ (信号年龄小时 / halfLifeHours)，未来时间按 1 计；
 * 因子得分 = Σ 原始分 × 衰减权重；综合分 = min(100, round(Σ 因子得分))。</p>
 */
@Service
public class RiskScoringService {

    public static final String TYPE_ALERT = "ALERT";
    public static final String TYPE_IOC = "IOC";
    public static final String TYPE_BEHAVIOR = "BEHAVIOR";
    public static final String TYPE_RESPONSE = "RESPONSE";
    public static final String TYPE_PROPAGATION = "PROPAGATION";

    /** 告警威胁级别(1-5) -> 权重；index 0 不使用 */
    public static final double[] ALERT_LEVEL_WEIGHTS = {0d, 2d, 6d, 10d, 16d, 24d};

    public static final double IOC_BASE = 15d;
    public static final double IOC_RISK_FACTOR = 0.25d;
    public static final double IOC_MAX = 40d;
    public static final double BEHAVIOR_FACTOR = 0.3d;
    public static final double RESPONSE_SUCCESS = 8d;
    public static final double RESPONSE_FAIL = 4d;

    private static final List<String> ORDER = List.of(TYPE_ALERT, TYPE_IOC, TYPE_BEHAVIOR, TYPE_RESPONSE);
    private static final Map<String, String> LABELS = Map.of(
            TYPE_ALERT, "告警",
            TYPE_IOC, "威胁情报命中",
            TYPE_BEHAVIOR, "行为异常",
            TYPE_RESPONSE, "响应动作",
            TYPE_PROPAGATION, "风险传播");

    /** 时间衰减权重：0.5 ^ (ageHours / halfLifeHours) */
    public double decay(LocalDateTime signalTime, LocalDateTime now, double halfLifeHours) {
        if (signalTime == null || now == null || halfLifeHours <= 0) return 1.0;
        double ageHours = Duration.between(signalTime, now).toMillis() / 3_600_000.0;
        if (ageHours <= 0) return 1.0;
        return Math.pow(0.5, ageHours / halfLifeHours);
    }

    public double alertWeight(Integer threatLevel) {
        int lv = threatLevel == null || threatLevel < 1 ? 1 : Math.min(5, threatLevel);
        return ALERT_LEVEL_WEIGHTS[lv];
    }

    public double iocRaw(Integer riskScore) {
        double r = riskScore == null ? 0 : Math.max(0, Math.min(100, riskScore));
        return Math.min(IOC_MAX, IOC_BASE + r * IOC_RISK_FACTOR);
    }

    public double behaviorRaw(Integer deviationScore) {
        double s = deviationScore == null ? 0 : Math.max(0, Math.min(100, deviationScore));
        return s * BEHAVIOR_FACTOR;
    }

    public double responseRaw(Integer status) {
        return status != null && status == 1 ? RESPONSE_SUCCESS : RESPONSE_FAIL;
    }

    /** 风险等级：≥80 CRITICAL / ≥60 HIGH / ≥40 MEDIUM / ≥20 LOW / >0 INFO / 0 NONE */
    public static String riskLevel(int score) {
        if (score >= 80) return "CRITICAL";
        if (score >= 60) return "HIGH";
        if (score >= 40) return "MEDIUM";
        if (score >= 20) return "LOW";
        if (score > 0) return "INFO";
        return "NONE";
    }

    /** 对单个实体的全部信号计分 */
    public Score scoreEntity(List<Signal> signals, LocalDateTime now, double halfLifeHours) {
        Score sc = new Score();
        if (signals == null || signals.isEmpty()) return sc;
        Map<String, Acc> acc = new LinkedHashMap<>();
        for (String t : ORDER) acc.put(t, new Acc());
        for (Signal s : signals) {
            Acc a = acc.get(s.getType());
            if (a == null) continue;
            double d = s.getTime() == null ? 1.0 : decay(s.getTime(), now, halfLifeHours);
            a.raw += s.getRawScore();
            a.decayed += s.getRawScore() * d;
            a.count++;
            if (s.getDetail() != null && !s.getDetail().isBlank()) {
                a.details.merge(s.getDetail(), 1, Integer::sum);
            }
            if (s.getTime() != null && (sc.maxSignalTime == null || s.getTime().isAfter(sc.maxSignalTime))) {
                sc.maxSignalTime = s.getTime();
            }
        }
        for (String t : ORDER) {
            Acc a = acc.get(t);
            if (a.count == 0) continue;
            sc.getFactors().add(new Factor(t, LABELS.get(t), round2(a.raw), round2(a.decayed), a.count,
                    detailText(a.details)));
            sc.setTypeScore(t, round2(a.decayed));
        }
        sc.setAlertCount(acc.get(TYPE_ALERT).count);
        sc.setIocCount(acc.get(TYPE_IOC).count);
        sc.setBehaviorCount(acc.get(TYPE_BEHAVIOR).count);
        sc.setResponseCount(acc.get(TYPE_RESPONSE).count);
        sc.recomputeTotal();
        return sc;
    }

    /** 追加风险传播因子并重算综合分（一跳扩散的落分入口） */
    public void addPropagation(Score sc, double raw, double capped, List<String> sources) {
        if (sc == null || capped <= 0) return;
        List<String> src = sources == null ? List.of() : sources;
        Factor f = new Factor(TYPE_PROPAGATION, LABELS.get(TYPE_PROPAGATION), round2(raw), round2(capped),
                src.size(), truncate(String.join("；", src), 500));
        sc.getFactors().add(f);
        sc.setPropagationScore(round2(capped));
        sc.setPropagationCount(src.size());
        sc.recomputeTotal();
    }

    private static String detailText(Map<String, Integer> details) {
        if (details.isEmpty()) return null;
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, Integer> e : details.entrySet()) {
            if (sb.length() > 0) sb.append("、");
            sb.append(e.getKey()).append("×").append(e.getValue());
        }
        return truncate(sb.toString(), 200);
    }

    private static String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max);
    }

    private static double round2(double v) {
        return Math.round(v * 100.0) / 100.0;
    }

    private static final class Acc {
        double raw;
        double decayed;
        int count;
        final Map<String, Integer> details = new LinkedHashMap<>();
    }

    /** 单条信号（已映射到实体） */
    @Data
    public static class Signal {
        private final String entityType;
        private final String entityValue;
        private final String type;
        private final double rawScore;
        private final LocalDateTime time;
        private final String detail;

        public Signal(String entityType, String entityValue, String type, double rawScore,
                      LocalDateTime time, String detail) {
            this.entityType = entityType;
            this.entityValue = entityValue;
            this.type = type;
            this.rawScore = rawScore;
            this.time = time;
            this.detail = detail;
        }
    }

    /** 可解释因子 */
    @Data
    public static class Factor {
        private String type;
        private String label;
        /** 衰减前原始分合计 */
        private double rawScore;
        /** 衰减后得分 */
        private double score;
        /** 信号条数 */
        private int count;
        /** 明细（如 5级×2、4级×1） */
        private String detail;

        public Factor() {
        }

        public Factor(String type, String label, double rawScore, double score, int count, String detail) {
            this.type = type;
            this.label = label;
            this.rawScore = rawScore;
            this.score = score;
            this.count = count;
            this.detail = detail;
        }
    }

    /** 单个实体的评分结果 */
    @Data
    public static class Score {
        private double alertScore;
        private double iocScore;
        private double behaviorScore;
        private double responseScore;
        private double propagationScore;
        private double total;
        private int alertCount;
        private int iocCount;
        private int behaviorCount;
        private int responseCount;
        private int propagationCount;
        private LocalDateTime maxSignalTime;
        private List<Factor> factors = new ArrayList<>();

        public void setTypeScore(String type, double score) {
            switch (type) {
                case TYPE_ALERT -> this.alertScore = score;
                case TYPE_IOC -> this.iocScore = score;
                case TYPE_BEHAVIOR -> this.behaviorScore = score;
                case TYPE_RESPONSE -> this.responseScore = score;
                case TYPE_PROPAGATION -> this.propagationScore = score;
                default -> {
                }
            }
        }

        public void recomputeTotal() {
            double sum = alertScore + iocScore + behaviorScore + responseScore + propagationScore;
            this.total = Math.max(0, Math.min(100, Math.round(sum * 100.0) / 100.0));
        }
    }
}
