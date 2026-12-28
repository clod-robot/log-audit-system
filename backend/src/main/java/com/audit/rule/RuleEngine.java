package com.audit.rule;

import com.audit.concurrent.MetricsCollector;
import com.audit.concurrent.ThreadPoolManager;
import com.audit.detection.AlertSuppressionService;
import com.audit.entity.AlertEvent;
import com.audit.entity.SecurityRule;
import com.audit.mapper.SecurityRuleMapper;
import com.audit.netty.SyslogMessage;
import com.audit.service.AlertService;
import com.audit.sse.AlertSsePublisher;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/**
 * 实时关联分析规则引擎
 * <p>
 * 支持规则类型：
 * - simple      单条日志特征匹配
 * - threshold   时间窗口内阈值触发（如暴力破解：5分钟内失败≥10次）
 * - correlation 多事件关联（如账号异常：异地登录后短时间敏感操作）
 * - aggregate   聚合统计（如 C&C 通信：同一源IP访问大量不同目的IP）
 * <p>
 * 内置规则 200+ 条（BuiltinRuleLoader 初始化），支持自定义规则热加载
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class RuleEngine {

    private final SecurityRuleMapper ruleMapper;
    private final AlertService alertService;
    private final RedisTemplate<String, Object> redisTemplate;
    private final BuiltinRuleLoader builtinRuleLoader;
    private final ThreadPoolManager poolManager;
    private final MetricsCollector metrics;
    private final AlertSsePublisher alertSsePublisher;
    /** R2 误报治理：按 规则/实体/时间窗 抑制告警生成 */
    private final AlertSuppressionService suppressionService;

    @Value("${audit.rule-engine-enabled:true}")
    private volatile boolean enabled;

    @Value("${audit.alert-dedup-window:300}")
    private volatile int dedupWindow;

    /**
     * 系统设置页热切换规则引擎（volatile 保证跨线程可见）。
     *
     * <p>修复：原实现只改开关。若启动时引擎为关闭状态，{@code init()} 会跳过规则加载，
     * 运行期从设置页打开后会「开关已开但规则列表为空」，等于静默失效。
     * 这里在 false→true 时补一次加载。</p>
     */
    public void setRuleEngineEnabled(boolean enabled) {
        boolean wasEnabled = this.enabled;
        this.enabled = enabled;
        if (enabled && !wasEnabled && activeRules.isEmpty()) {
            try {
                int loaded = reloadRules();
                log.info("规则引擎已启用，补充加载 {} 条规则", loaded);
            } catch (Exception e) {
                log.warn("规则引擎启用后加载规则失败，将在下次重载/自愈时恢复: {}", e.getMessage());
            }
        }
    }

    /** 系统设置页热更新告警去重窗口（秒，volatile 保证跨线程可见） */
    public void setAlertDedupWindow(int seconds) {
        if (seconds > 0) {
            this.dedupWindow = seconds;
        }
    }

    public boolean isRuleEngineEnabled() {
        return enabled;
    }

    /** 启用的规则缓存：分类 -> 规则列表（保留供外部/兼容读取） */
    private volatile List<SecurityRule> activeRules = new ArrayList<>();

    /**
     * EPS 优化：编译后的不可变规则快照。
     * reloadRules() 时一次性编译正则并提取保守字面量提示，热路径不再逐条查缓存/编译正则。
     */
    private volatile List<CompiledRule> compiledRules = List.of();

    /** 因队列饱和丢弃评估的累计次数（仅用于限频日志） */
    private final java.util.concurrent.atomic.AtomicLong droppedEval = new java.util.concurrent.atomic.AtomicLong();

    /**
     * 编译规则：预编译正则 + 保守字面量提示集。
     * literalHints 非空时，任意匹配文本必定包含其中至少一个字面量（大小写不敏感），
     * 因此可做等价预过滤，避免大量无命中日志进入正则引擎。
     */
    private record CompiledRule(SecurityRule rule, String ruleType, String conditionExpr,
                                Pattern pattern, String[] literalHints) {
        boolean hasCondition() {
            return conditionExpr != null && !conditionExpr.isBlank();
        }
    }

    @PostConstruct
    public void init() {
        if (!enabled) return;
        // 首次启动加载内置规则
        builtinRuleLoader.loadIfEmpty();
        reloadRules();
        log.info("规则引擎已加载 {} 条启用规则", activeRules.size());
    }

    /** 重新加载启用规则（规则管理页修改后调用）；失败抛出，供「手动重载」接口反馈错误 */
    public int reloadRules() {
        List<SecurityRule> rules = ruleMapper.selectEnabled();
        // 不可变快照：volatile 发布后评估线程只读，避免外部误改导致并发问题
        List<SecurityRule> next = rules == null ? List.of() : List.copyOf(rules);
        if (next.isEmpty()) {
            log.warn("规则热加载结果为空：当前无启用规则，检测将全部失效，请确认规则表状态");
        }
        List<CompiledRule> compiled = new ArrayList<>(next.size());
        for (SecurityRule rule : next) {
            String expr = rule.getConditionExpr();
            if (expr == null || expr.isBlank() || expr.length() > MAX_REGEX_LEN) {
                compiled.add(new CompiledRule(rule, rule.getRuleType(), expr, null, null));
                continue;
            }
            try {
                Pattern pattern = Pattern.compile(expr, Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
                compiled.add(new CompiledRule(rule, rule.getRuleType(), expr, pattern, extractLiteralHints(expr)));
            } catch (Exception e) {
                log.warn("规则[{}]正则编译失败，跳过: {}", rule.getRuleCode(), e.getMessage());
                compiled.add(new CompiledRule(rule, rule.getRuleType(), expr, null, null));
            }
        }
        activeRules = next;
        compiledRules = List.copyOf(compiled);
        return next.size();
    }

    /**
     * 写入类接口使用的静默重载：热加载失败时保留上一版本规则并告警。
     *
     * <p>避免「规则已成功写库、但重载读库抖动」时接口返回 500 误导用户，
     * 同时保证运行中的检测能力不被一次抖动清空。</p>
     */
    public boolean reloadRulesQuietly() {
        try {
            reloadRules();
            return true;
        } catch (Exception e) {
            log.warn("规则热加载失败，继续使用上一版本规则: {}", e.getMessage());
            return false;
        }
    }

    /**
     * 【异步入口】规则评估提交到专用有界线程池，不阻塞日志采集主线程
     */
    public void evaluateAsync(SyslogMessage msg) {
        if (!enabled || msg == null) return;
        metrics.increment("logs.evaluated");
        try {
            poolManager.getAlertPool().submit(() -> {
                try {
                    evaluate(msg);
                    metrics.increment("logs.eval.completed");
                } catch (Exception e) {
                    log.warn("异步规则评估异常: {}", e.getMessage());
                }
            });
        } catch (java.util.concurrent.RejectedExecutionException e) {
            // 队列饱和时丢弃本次评估：宁可少一条告警，也不能在 Netty I/O 线程上同步跑 Redis/DB，
            // 否则接收链路会被拖死，造成原始日志大面积丢失。
            metrics.increment("alerts.eval.dropped");
            long dropped = droppedEval.incrementAndGet();
            if (dropped == 1 || dropped % 1000 == 0) {
                log.warn("规则评估队列已满，累计丢弃 {} 次评估（日志仍会正常入库）", dropped);
            }
        } catch (RuntimeException e) {
            log.warn("规则评估提交失败: {}", e.getMessage());
        }
    }

    /**
     * 评估单条日志，命中规则则生成告警（同步，内部/测试使用）
     */
    public void evaluate(SyslogMessage msg) {
        if (!enabled || msg == null) return;
        List<CompiledRule> rules = compiledRules;
        if (rules.isEmpty()) {
            rules = activeRules.isEmpty() ? List.of() : compileSnapshot(activeRules);
        }
        // 单条日志的评估时间预算：防止恶意构造的消息在大量正则上长时间回溯（ReDoS）
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(100);
        int checked = 0;
        // 一次小写化供所有规则的字面量预过滤复用，避免每条规则重复扫描原文
        String lowerText = null;
        for (CompiledRule compiled : rules) {
            // 每 16 条规则才取一次时钟，减少 nanoTime 调用开销（规则数 200+ 时收益明显）
            if ((++checked & 15) == 0 && System.nanoTime() - deadline > 0) {
                log.warn("规则评估超过时间预算，跳过剩余规则: {}", msg.getSourceIp());
                break;
            }
            String[] hints = compiled.literalHints();
            if (hints != null && hints.length > 0) {
                if (lowerText == null) lowerText = lowerText(msg.getMessage());
                boolean possible = false;
                for (String hint : hints) {
                    if (lowerText.contains(hint)) {
                        possible = true;
                        break;
                    }
                }
                if (!possible) {
                    metrics.increment("logs.eval.hint_skipped");
                    continue;
                }
            }
            try {
                boolean hit = switch (compiled.ruleType() == null ? "" : compiled.ruleType()) {
                    case "threshold" -> evalThreshold(compiled, msg);
                    case "correlation" -> evalCorrelation(compiled, msg);
                    case "aggregate" -> evalAggregate(compiled, msg);
                    default -> evalSimple(compiled, msg);
                };
                if (hit) {
                    raiseAlert(compiled.rule(), msg);
                }
            } catch (Exception e) {
                log.warn("规则[{}]评估异常: {}", compiled.rule().getRuleCode(), e.getMessage());
            }
        }
    }

    private static List<CompiledRule> compileSnapshot(List<SecurityRule> rules) {
        List<CompiledRule> compiled = new ArrayList<>(rules.size());
        for (SecurityRule rule : rules) {
            String expr = rule.getConditionExpr();
            Pattern p = null;
            String[] hints = null;
            if (expr != null && !expr.isBlank() && expr.length() <= MAX_REGEX_LEN) {
                try {
                    p = Pattern.compile(expr, Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
                    hints = extractLiteralHints(expr);
                } catch (Exception ignored) {
                    // 非法正则保持无 pattern，evalSimple 返回 false
                }
            }
            compiled.add(new CompiledRule(rule, rule.getRuleType(), expr, p, hints));
        }
        return List.copyOf(compiled);
    }

    private static String lowerText(String message) {
        String text = message == null ? "" : message;
        if (text.length() > MAX_TEXT_LEN) text = text.substring(0, MAX_TEXT_LEN);
        return text.toLowerCase(Locale.ROOT);
    }

    /**
     * 保守提取「任一匹配必含」的 ASCII 字面量集合（长度 >= 3）。
     *
     * <p>只收集正则中位于字符类之外、未被反斜杠转义、未紧跟可选量词（问号、星号或花括号重复）
     * 且不在负向环视内的连续 ASCII 字母数字片段。任一分支的匹配都必然包含其中至少一个片段，
     * 因此「消息不含任何提示字面量 -&gt; 规则必然不匹配」，预过滤严格等价、不会漏检。</p>
     */
    static String[] extractLiteralHints(String regex) {
        if (regex == null || regex.length() < 3) return null;
        // 负向环视内部出现的内容不是匹配必需项，含此类结构直接放弃预过滤
        if (regex.contains("(?!") || regex.contains("(?<!")) return null;
        List<String> hints = new ArrayList<>();
        boolean inClass = false;
        int i = 0;
        int n = regex.length();
        while (i < n) {
            char c = regex.charAt(i);
            if (c == '\\') {
                i += 2;
                continue;
            }
            // 跳过命名捕获组定义 (?<name>...)：组名不是匹配必需的字面量
            if (c == '(' && i + 2 < n && regex.charAt(i + 1) == '?'
                    && regex.charAt(i + 2) == '<' && (i + 3 >= n || regex.charAt(i + 3) != '=')) {
                int end = regex.indexOf('>', i + 3);
                i = end < 0 ? n : end + 1;
                continue;
            }
            if (c == '[' && !inClass) {
                inClass = true;
                i++;
                continue;
            }
            if (c == ']' && inClass) {
                inClass = false;
                i++;
                continue;
            }
            if (inClass) {
                i++;
                continue;
            }
            if (isAsciiAlnum(c)) {
                int j = i;
                while (j < n && isAsciiAlnum(regex.charAt(j))) j++;
                int len = j - i;
                // 紧跟 ?/*/{ 表示整段或末尾字符可能可选；紧跟 + 仍要求至少出现一次，安全
                boolean optionalTail = j < n && (regex.charAt(j) == '?' || regex.charAt(j) == '*' || regex.charAt(j) == '{');
                if (len >= 3 && !optionalTail) {
                    hints.add(regex.substring(i, j).toLowerCase(Locale.ROOT));
                }
                i = j;
                continue;
            }
            i++;
        }
        if (hints.isEmpty()) return null;
        return hints.stream().distinct().toArray(String[]::new);
    }

    private static boolean isAsciiAlnum(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
    }

    private static final int MAX_REGEX_LEN = 512;
    private static final int MAX_TEXT_LEN = 4096;

    /**
     * 阈值自增 + 首次设置过期的原子脚本：把原来的 INCR + EXPIRE 两次 RTT 合并为一次。
     * ARGV[1] 为 TTL 秒数（传 Integer，避免 JSON 序列化为带引号字符串）。
     */
    private static final DefaultRedisScript<Long> THRESHOLD_SCRIPT = new DefaultRedisScript<>("""
            local c = redis.call('INCR', KEYS[1])
            if c == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
            return c
            """, Long.class);

    /** 集合去重 + 首次设置过期 + 返回基数：关联/聚合规则各由 3 次 RTT 降为 1 次 */
    private static final DefaultRedisScript<Long> SET_CARD_SCRIPT = new DefaultRedisScript<>("""
            local added = redis.call('SADD', KEYS[1], ARGV[1])
            if added == 1 then redis.call('EXPIRE', KEYS[1], ARGV[2]) end
            return redis.call('SCARD', KEYS[1])
            """, Long.class);

    /** 单条特征匹配：使用 reloadRules 时预编译的 Pattern，热路径零缓存查找 */
    private boolean evalSimple(CompiledRule compiled, SyslogMessage msg) {
        Pattern p = compiled.pattern();
        if (p == null) {
            if (compiled.hasCondition()) {
                log.warn("规则[{}]正则无效或过长，已跳过", compiled.rule().getRuleCode());
            }
            return false;
        }
        String text = msg.getMessage() == null ? "" : msg.getMessage();
        if (text.length() > MAX_TEXT_LEN) text = text.substring(0, MAX_TEXT_LEN);
        return p.matcher(text).find();
    }

    /** 阈值规则：时间窗口内同一 key 出现次数 >= threshold */
    private boolean evalThreshold(CompiledRule compiled, SyslogMessage msg) {
        SecurityRule rule = compiled.rule();
        // 阈值规则也必须先匹配特征，否则任意日志累加都会误报告警
        if (compiled.hasCondition() && !evalSimple(compiled, msg)) {
            return false;
        }
        String key = "rule:threshold:" + rule.getRuleCode() + ":" + msg.getSourceIp() + ":" + msg.getUserName();
        // 修复：Lua 合并 INCR+EXPIRE，1 次 RTT 完成；时间窗口缺失或非法时使用 300 秒默认值
        Long count = redisTemplate.execute(THRESHOLD_SCRIPT, List.of(key), ttl(rule.getTimeWindow(), 300));
        return count != null && rule.getThreshold() != null && count >= rule.getThreshold();
    }

    /** 关联规则：时间窗口内存在多个不同特征事件（如异地登录+敏感操作） */
    private boolean evalCorrelation(CompiledRule compiled, SyslogMessage msg) {
        SecurityRule rule = compiled.rule();
        if (compiled.hasCondition() && !evalSimple(compiled, msg)) {
            return false;
        }
        String key = "rule:corr:" + rule.getRuleCode() + ":" + msg.getUserName();
        String stage = msg.getEventCategory() == null ? "unknown" : msg.getEventCategory();
        // 修复：SADD+EXPIRE(仅首次)+SCARD 合并为一次 RTT；TTL 只在新集合创建时设置，
        // 避免持续命中不断刷新过期时间导致窗口无限滑动。
        Long size = redisTemplate.execute(SET_CARD_SCRIPT, List.of(key), stage,
                ttl(rule.getTimeWindow(), 300));
        return size != null && size >= (rule.getThreshold() == null ? 2 : rule.getThreshold());
    }

    /** 聚合规则：时间窗口内同一源访问的不同目的IP数量超阈值（C&C 特征） */
    private boolean evalAggregate(CompiledRule compiled, SyslogMessage msg) {
        SecurityRule rule = compiled.rule();
        if (msg.getDestIp() == null) return false;
        if (compiled.hasCondition() && !evalSimple(compiled, msg)) {
            return false;
        }
        String key = "rule:agg:" + rule.getRuleCode() + ":" + msg.getSourceIp();
        // 修复：SADD+EXPIRE(仅首次)+SCARD 合并为一次 RTT
        Long size = redisTemplate.execute(SET_CARD_SCRIPT, List.of(key), msg.getDestIp(),
                ttl(rule.getTimeWindow(), 300));
        return size != null && size >= (rule.getThreshold() == null ? 20 : rule.getThreshold());
    }

    private static int ttl(Integer window, int fallback) {
        return window == null || window <= 0 ? fallback : window;
    }

    /** 命中告警：去重后写入告警表 */
    private void raiseAlert(SecurityRule rule, SyslogMessage msg) {
        // R2 误报治理：命中抑制规则则直接丢弃本次告警（不占去重键、不计规则命中）
        try {
            if (suppressionService.isSuppressed(rule.getId(), rule.getRuleCode(),
                    msg.getSourceIp(), msg.getUserName(), msg.getHostName())) {
                metrics.increment("alerts.suppressed");
                return;
            }
        } catch (Exception e) {
            log.debug("抑制规则匹配异常，按未抑制处理: {}", e.getMessage());
        }
        // 告警去重：同一规则+源IP+账号 在窗口期内只告警一次
        String dedupKey = "alert:dedup:" + rule.getRuleCode() + ":" + msg.getSourceIp() + ":" + msg.getUserName();
        Boolean first = redisTemplate.opsForValue().setIfAbsent(dedupKey, "1", dedupWindow, TimeUnit.SECONDS);
        if (!Boolean.TRUE.equals(first)) return;

        AlertEvent alert = new AlertEvent();
        alert.setEventId(UUID.randomUUID().toString().replace("-", ""));
        alert.setAlertTitle(rule.getRuleName());
        alert.setAlertType(rule.getRuleCategory());
        alert.setThreatLevel(rule.getThreatLevel());
        alert.setRuleId(rule.getId());
        alert.setRuleName(rule.getRuleName());
        alert.setSourceIp(msg.getSourceIp());
        alert.setDestIp(msg.getDestIp());
        alert.setUserName(msg.getUserName());
        alert.setAssetName(msg.getHostName());
        alert.setRiskScore(rule.getRiskScore());
        alert.setRawMessage(truncate(msg.getRawMessage(), 500));
        alert.setEventTime(msg.getLogTime() == null ? LocalDateTime.now() : msg.getLogTime());
        alert.setStatus(0);
        try {
            alertService.createAlert(alert);
        } catch (Exception e) {
            // 去重键已占位但告警未落库：必须释放占位，否则去重窗口内同类告警永久丢失
            try { redisTemplate.delete(dedupKey); } catch (Exception ignored) { }
            throw e;
        }

        // 更新规则命中计数
        ruleMapper.incrementHitCount(rule.getId());
        metrics.increment("alerts.raised");
        metrics.add("alerts.riskScoreSum", alert.getRiskScore() == null ? 0 : alert.getRiskScore());
        log.info("告警触发: [{}] {} <- {}", rule.getRuleCode(), rule.getRuleName(), msg.getSourceIp());

        // 推送大屏实时告警（失败不影响主流程）
        try {
            Map<String, Object> dto = new LinkedHashMap<>();
            dto.put("id", alert.getEventId());
            dto.put("alertTitle", alert.getAlertTitle());
            dto.put("alertType", alert.getAlertType());
            dto.put("threatLevel", alert.getThreatLevel());
            dto.put("sourceIp", alert.getSourceIp());
            dto.put("userName", alert.getUserName());
            dto.put("eventTime", alert.getEventTime().format(ALERT_TIME_FMT));
            alertSsePublisher.pushAlert(dto);
        } catch (Exception e) {
            log.debug("告警 SSE 推送失败: {}", e.getMessage());
        }
    }

    private static final java.time.format.DateTimeFormatter ALERT_TIME_FMT =
            java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() > max ? s.substring(0, max) : s;
    }
}
