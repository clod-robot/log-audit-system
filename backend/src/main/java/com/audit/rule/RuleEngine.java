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
import java.util.concurrent.ConcurrentHashMap;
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

    /** 启用的规则缓存：分类 -> 规则列表 */
    private volatile List<SecurityRule> activeRules = new ArrayList<>();

    /** 因队列饱和丢弃评估的累计次数（仅用于限频日志） */
    private final java.util.concurrent.atomic.AtomicLong droppedEval = new java.util.concurrent.atomic.AtomicLong();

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
        activeRules = next;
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
                try { evaluate(msg); }
                catch (Exception e) { log.warn("异步规则评估异常: {}", e.getMessage()); }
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
        // 单条日志的评估时间预算：防止恶意构造的消息在大量正则上长时间回溯（ReDoS）
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(100);
        int checked = 0;
        for (SecurityRule rule : activeRules) {
            // 每 16 条规则才取一次时钟，减少 nanoTime 调用开销（规则数 200+ 时收益明显）
            if ((++checked & 15) == 0 && System.nanoTime() - deadline > 0) {
                log.warn("规则评估超过时间预算，跳过剩余规则: {}", msg.getSourceIp());
                break;
            }
            try {
                boolean hit = switch (rule.getRuleType()) {
                    case "threshold" -> evalThreshold(rule, msg);
                    case "correlation" -> evalCorrelation(rule, msg);
                    case "aggregate" -> evalAggregate(rule, msg);
                    default -> evalSimple(rule, msg);
                };
                if (hit) {
                    raiseAlert(rule, msg);
                }
            } catch (Exception e) {
                log.warn("规则[{}]评估异常: {}", rule.getRuleCode(), e.getMessage());
            }
        }
    }

    /** 正则缓存：避免每条日志重复编译，且便于长度上限管控 */
    private static final ConcurrentHashMap<String, Pattern> PATTERN_CACHE = new ConcurrentHashMap<>();
    private static final int MAX_REGEX_LEN = 512;
    private static final int MAX_TEXT_LEN = 4096;
    private static final int MAX_PATTERN_CACHE = 5000;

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

    /** 单条特征匹配：conditionExpr 为正则，匹配消息正文 */
    private boolean evalSimple(SecurityRule rule, SyslogMessage msg) {
        String text = msg.getMessage() == null ? "" : msg.getMessage();
        String expr = rule.getConditionExpr();
        if (expr == null || expr.isBlank()) return false;
        // 安全修复：限制正则与文本长度，缓解 ReDoS；预编译缓存提升性能
        if (expr.length() > MAX_REGEX_LEN) {
            log.warn("规则[{}]正则过长({}字符)，已跳过", rule.getRuleCode(), expr.length());
            return false;
        }
        if (text.length() > MAX_TEXT_LEN) text = text.substring(0, MAX_TEXT_LEN);
        try {
            if (PATTERN_CACHE.size() > MAX_PATTERN_CACHE) {
                // 原实现整表 clear 会导致下一批日志全部重新编译（抖动）；
                // 这里只淘汰约 10% 条目，保留热点正则。
                int quota = MAX_PATTERN_CACHE / 10;
                for (String k : PATTERN_CACHE.keySet()) {
                    if (quota-- <= 0) break;
                    PATTERN_CACHE.remove(k);
                }
            }
            Pattern p = PATTERN_CACHE.computeIfAbsent(expr,
                    e -> Pattern.compile(e, Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE));
            return p.matcher(text).find();
        } catch (Exception e) {
            return false;
        }
    }

    /** 阈值规则：时间窗口内同一 key 出现次数 >= threshold */
    private boolean evalThreshold(SecurityRule rule, SyslogMessage msg) {
        // 阈值规则也必须先匹配特征，否则任意日志累加都会误报告警
        if (hasCondition(rule) && !evalSimple(rule, msg)) {
            return false;
        }
        String key = "rule:threshold:" + rule.getRuleCode() + ":" + msg.getSourceIp() + ":" + msg.getUserName();
        // 修复：Lua 合并 INCR+EXPIRE，1 次 RTT 完成；时间窗口缺失或非法时使用 300 秒默认值
        Long count = redisTemplate.execute(THRESHOLD_SCRIPT, List.of(key), ttl(rule.getTimeWindow(), 300));
        return count != null && rule.getThreshold() != null && count >= rule.getThreshold();
    }

    /** 关联规则：时间窗口内存在多个不同特征事件（如异地登录+敏感操作） */
    private boolean evalCorrelation(SecurityRule rule, SyslogMessage msg) {
        if (hasCondition(rule) && !evalSimple(rule, msg)) {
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
    private boolean evalAggregate(SecurityRule rule, SyslogMessage msg) {
        if (msg.getDestIp() == null) return false;
        if (hasCondition(rule) && !evalSimple(rule, msg)) {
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

    private static boolean hasCondition(SecurityRule rule) {
        return rule.getConditionExpr() != null && !rule.getConditionExpr().isBlank();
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
