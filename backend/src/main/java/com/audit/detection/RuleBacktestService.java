package com.audit.detection;

import com.audit.entity.AuditLog;
import com.audit.entity.SecurityRule;
import com.audit.mapper.SecurityRuleMapper;
import com.audit.security.DataScopeHelper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 规则回测（dry-run）：给定规则（已存在的 ruleId，或临时的 conditionExpr/ruleType/threshold/timeWindow）
 * 与时间范围，对历史日志（按当前检索引擎 MySQL / ES 的 {@link BacktestLogSource}）做只读评估，
 * 输出「条件命中日志数 / 触发次数（模拟告警去重）/ 命中样本」。
 *
 * <p><b>不产生任何副作用</b>：不写告警、不写 Redis、不更新规则命中计数、不改生产状态。</p>
 *
 * <p><b>评估语义</b>（与 RuleEngine 对齐的离线近似）：
 * <ul>
 *   <li>simple：正则对 rawMessage（截断 4096 字符）做大小写不敏感 {@code find()}，与在线 evalSimple 一致；</li>
 *   <li>threshold：同一 (sourceIp, userName) 在 timeWindow 秒滑动窗口内命中数 ≥ threshold 视为触发；
 *       触发后 300 秒（去重窗口）内不重复计数；</li>
 *   <li>correlation：同一 userName 在时间窗内不同 eventCategory 数 ≥ threshold（默认 2）视为触发；</li>
 *   <li>aggregate：同一 sourceIp 在时间窗内不同 destIp 数 ≥ threshold（默认 20）视为触发；</li>
 *   <li>conditionExpr 为空时视为所有日志都满足条件（仅对 threshold 等统计型规则有意义）。</li>
 * </ul>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class RuleBacktestService {

    private static final int MAX_REGEX_LEN = 512;
    private static final int MAX_TEXT_LEN = 4096;
    private static final Set<String> RULE_TYPES = Set.of("simple", "threshold", "correlation", "aggregate");
    private static final DateTimeFormatter DF = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final DateTimeFormatter DF_T = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss");

    private final BacktestLogSource logSource;
    private final SecurityRuleMapper ruleMapper;

    /** 分级分权数据面（审查项 G4）：SELF 仅回测本人账号日志；NODE 无归属列默认拒绝 */
    @Autowired(required = false)
    private DataScopeHelper dataScopeHelper;

    @Value("${audit.detection.backtest.max-scan:200000}")
    private int defaultMaxScan;

    @Value("${audit.detection.backtest.batch-size:1000}")
    private int defaultBatchSize;

    @Value("${audit.detection.backtest.max-range-days:31}")
    private int maxRangeDays;

    @Value("${audit.alert-dedup-window:300}")
    private int dedupWindowSeconds;

    /**
     * 执行回测。
     *
     * @param req 请求参数：ruleId 或 conditionExpr；ruleType / threshold / timeWindow 可选；
     *            startTime / endTime（yyyy-MM-dd HH:mm:ss 或 ISO）；sampleLimit（默认 10，最大 50）；
     *            maxScan（默认配置值，最大 2000000）
     */
    public Map<String, Object> backtest(Map<String, Object> req) {
        long t0 = System.nanoTime();
        Map<String, Object> r = req == null ? Map.of() : req;

        Long ruleId = parseLong(r.get("ruleId"));
        String ruleType;
        String expr;
        Integer timeWindow;
        Integer threshold;
        String ruleName = null;
        String ruleCode = null;

        if (ruleId != null) {
            SecurityRule rule = ruleMapper.selectById(ruleId);
            if (rule == null) {
                throw new IllegalArgumentException("规则不存在: " + ruleId);
            }
            ruleName = rule.getRuleName();
            ruleCode = rule.getRuleCode();
            ruleType = rule.getRuleType() == null ? "simple" : rule.getRuleType();
            expr = rule.getConditionExpr();
            timeWindow = rule.getTimeWindow();
            threshold = rule.getThreshold();
        } else {
            ruleType = str(r.get("ruleType"));
            if (ruleType == null || ruleType.isBlank()) ruleType = "simple";
            expr = str(r.get("conditionExpr"));
            timeWindow = parseInt(r.get("timeWindow"));
            threshold = parseInt(r.get("threshold"));
        }
        ruleType = ruleType.trim().toLowerCase();
        if (!RULE_TYPES.contains(ruleType)) {
            throw new IllegalArgumentException("ruleType 仅支持 simple/threshold/correlation/aggregate");
        }
        if (ruleId == null && (expr == null || expr.isBlank())) {
            throw new IllegalArgumentException("缺少 ruleId 或 conditionExpr");
        }
        Pattern pattern = null;
        if (expr != null && !expr.isBlank()) {
            if (expr.length() > MAX_REGEX_LEN) {
                throw new IllegalArgumentException("条件表达式不能超过 " + MAX_REGEX_LEN + " 字符");
            }
            try {
                pattern = Pattern.compile(expr, Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
            } catch (Exception e) {
                throw new IllegalArgumentException("条件表达式不是合法正则: " + e.getMessage());
            }
        }

        LocalDateTime start = parseTime(r.get("startTime"), "startTime");
        LocalDateTime end = parseTime(r.get("endTime"), "endTime");
        if (start == null) {
            throw new IllegalArgumentException("缺少 startTime");
        }
        if (end == null) end = LocalDateTime.now();
        if (!end.isAfter(start)) {
            throw new IllegalArgumentException("endTime 必须晚于 startTime");
        }
        int maxDays = maxRangeDays > 0 ? maxRangeDays : 31;
        if (Duration.between(start, end).compareTo(Duration.ofDays(maxDays)) > 0) {
            throw new IllegalArgumentException("回测时间范围不能超过 " + maxDays + " 天，请缩小范围");
        }

        int sampleLimit = parseIntOr(r.get("sampleLimit"), 10);
        sampleLimit = Math.max(1, Math.min(sampleLimit, 50));
        int maxScan = parseIntOr(r.get("maxScan"), defaultMaxScan > 0 ? defaultMaxScan : 200000);
        maxScan = Math.max(1, Math.min(maxScan, 2_000_000));
        int batchSize = defaultBatchSize > 0 ? Math.min(defaultBatchSize, 5000) : 1000;
        int win = timeWindow != null && timeWindow > 0 ? Math.min(timeWindow, 86400) : 300;
        int th = threshold != null && threshold > 0 ? threshold : switch (ruleType) {
            case "correlation" -> 2;
            case "aggregate" -> 20;
            default -> 1;
        };
        int dedupSec = dedupWindowSeconds > 0 ? dedupWindowSeconds : 300;

        // G4：数据范围过滤。SELF 只评估 userName 为本人的日志；NODE 因日志无节点归属列默认拒绝（返回零结果）
        DataScopeHelper.Scope scope = dataScopeHelper == null ? null : dataScopeHelper.current();
        boolean denyAll = false;
        String selfUser = null;
        if (scope != null) {
            if ("NODE".equals(scope.mode())) {
                denyAll = !scope.showUnassigned();
            } else if ("SELF".equals(scope.mode())) {
                selfUser = scope.username();
            }
        }
        Evaluator ev = new Evaluator(ruleType, pattern, win, th, dedupSec, sampleLimit);
        final Pattern pt = pattern;
        final String selfUserFinal = selfUser;
        long scanned;
        if (denyAll) {
            scanned = 0;
        } else {
            scanned = logSource.scan(start, end, maxScan, batchSize, batch -> {
                for (AuditLog log : batch) {
                    if (log == null) continue;
                    if (selfUserFinal != null && !selfUserFinal.equals(log.getUserName())) continue;
                    ev.accept(log, pt);
                }
            });
        }
        // threshold 等统计型规则在流结束后无额外触发；触发均在事件到达时已计入

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", true);
        out.put("engine", logSource.engineName());
        out.put("ruleId", ruleId);
        out.put("ruleCode", ruleCode);
        out.put("ruleName", ruleName);
        out.put("ruleType", ruleType);
        out.put("conditionExpr", expr);
        out.put("timeWindow", win);
        out.put("threshold", th);
        out.put("startTime", start.toString());
        out.put("endTime", end.toString());
        out.put("scanned", scanned);
        out.put("truncated", scanned >= maxScan);
        out.put("matchedLogs", ev.matchedLogs);
        out.put("triggered", ev.triggered);
        out.put("samples", ev.samples);
        out.put("scope", scope == null ? "ALL" : scope.mode());
        out.put("durationMs", (System.nanoTime() - t0) / 1_000_000L);
        return out;
    }

    /** 单次回测的评估状态（非线程安全，一次回测一个实例） */
    private static final class Evaluator {
        final String ruleType;
        final Pattern pattern;
        final long winMs;
        final int threshold;
        final long dedupMs;
        final int sampleLimit;
        long matchedLogs = 0;
        long triggered = 0;
        final List<Map<String, Object>> samples = new ArrayList<>();
        // threshold: key -> 命中时间戳队列
        final Map<String, Deque<Long>> tsByKey = new HashMap<>();
        // correlation / aggregate: key -> 窗口内不同值计数
        final Map<String, ValueWindow> valueWindows = new HashMap<>();
        final Map<String, Long> lastAlertAt = new HashMap<>();

        Evaluator(String ruleType, Pattern pattern, int winSec, int threshold, int dedupSec, int sampleLimit) {
            this.ruleType = ruleType;
            this.pattern = pattern;
            this.winMs = winSec * 1000L;
            this.threshold = threshold;
            this.dedupMs = dedupSec * 1000L;
            this.sampleLimit = sampleLimit;
        }

        void accept(AuditLog log, Pattern pt) {
            String text = log.getRawMessage() == null ? "" : log.getRawMessage();
            if (text.length() > MAX_TEXT_LEN) text = text.substring(0, MAX_TEXT_LEN);
            boolean matched = pt == null || pt.matcher(text).find();
            if (!matched) return;
            matchedLogs++;
            LocalDateTime lt = log.getLogTime();
            long t = lt == null ? 0L : lt.atZone(java.time.ZoneId.systemDefault()).toInstant().toEpochMilli();
            switch (ruleType) {
                case "threshold" -> {
                    String key = nz(log.getSourceIp()) + "|" + nz(log.getUserName());
                    Deque<Long> dq = tsByKey.computeIfAbsent(key, k -> new ArrayDeque<>());
                    dq.addLast(t);
                    while (!dq.isEmpty() && dq.peekFirst() < t - winMs) dq.pollFirst();
                    if (dq.size() >= threshold && allowAlert(key, t)) {
                        triggered++;
                        sample(log);
                    }
                }
                case "correlation" -> {
                    String key = nz(log.getUserName());
                    String value = nz(log.getEventCategory());
                    ValueWindow w = valueWindows.computeIfAbsent(key, k -> new ValueWindow(winMs));
                    w.add(t, value);
                    if (w.distinct() >= threshold && allowAlert("c:" + key, t)) {
                        triggered++;
                        sample(log);
                    }
                }
                case "aggregate" -> {
                    String value = nz(log.getDestIp());
                    if ("-".equals(value)) return;
                    String key = nz(log.getSourceIp());
                    ValueWindow w = valueWindows.computeIfAbsent(key, k -> new ValueWindow(winMs));
                    w.add(t, value);
                    if (w.distinct() >= threshold && allowAlert("a:" + key, t)) {
                        triggered++;
                        sample(log);
                    }
                }
                default -> {
                    triggered++;
                    sample(log);
                }
            }
        }

        private boolean allowAlert(String key, long t) {
            Long last = lastAlertAt.get(key);
            if (last != null && t - last < dedupMs) return false;
            lastAlertAt.put(key, t);
            return true;
        }

        private void sample(AuditLog log) {
            if (samples.size() >= sampleLimit) return;
            Map<String, Object> s = new LinkedHashMap<>();
            s.put("id", log.getId());
            s.put("eventId", log.getEventId());
            s.put("logTime", log.getLogTime() == null ? null : log.getLogTime().format(DF));
            s.put("sourceIp", log.getSourceIp());
            s.put("destIp", log.getDestIp());
            s.put("userName", log.getUserName());
            s.put("hostName", log.getHostName());
            s.put("eventName", log.getEventName());
            String raw = log.getRawMessage();
            s.put("rawMessage", raw == null ? null : (raw.length() > 200 ? raw.substring(0, 200) : raw));
            samples.add(s);
        }

        private static String nz(String s) {
            return s == null || s.isBlank() ? "-" : s;
        }
    }

    /** 滑动窗口内不同值的去重计数 */
    private static final class ValueWindow {
        final long winMs;
        final Deque<long[]> order = new ArrayDeque<>();
        final Deque<String> values = new ArrayDeque<>();
        final Map<String, Integer> counts = new HashMap<>();

        ValueWindow(long winMs) {
            this.winMs = winMs;
        }

        void add(long t, String v) {
            order.addLast(new long[]{t});
            values.addLast(v);
            counts.merge(v, 1, Integer::sum);
            while (!order.isEmpty() && order.peekFirst()[0] < t - winMs) {
                order.pollFirst();
                String old = values.pollFirst();
                Integer c = counts.get(old);
                if (c == null || c <= 1) counts.remove(old);
                else counts.put(old, c - 1);
            }
        }

        int distinct() {
            return counts.size();
        }
    }

    private static LocalDateTime parseTime(Object o, String field) {
        if (o == null) return null;
        String s = String.valueOf(o).trim();
        if (s.isEmpty()) return null;
        for (DateTimeFormatter f : new DateTimeFormatter[]{DF, DF_T, DateTimeFormatter.ISO_LOCAL_DATE_TIME}) {
            try {
                return LocalDateTime.parse(s, f);
            } catch (Exception ignored) {
                // try next
            }
        }
        throw new IllegalArgumentException(field + " 时间格式非法（支持 yyyy-MM-dd HH:mm:ss 或 ISO）: " + s);
    }

    private static Long parseLong(Object o) {
        if (o == null) return null;
        String s = String.valueOf(o).trim();
        if (s.isEmpty()) return null;
        try {
            return Long.valueOf(s);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("ruleId 必须为数字");
        }
    }

    private static Integer parseInt(Object o) {
        if (o == null) return null;
        String s = String.valueOf(o).trim();
        if (s.isEmpty()) return null;
        try {
            return Integer.valueOf(s);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static int parseIntOr(Object o, int def) {
        Integer v = parseInt(o);
        return v == null ? def : v;
    }

    private static String str(Object o) {
        return o == null ? null : String.valueOf(o);
    }
}
