package com.audit.threatintel;

import com.audit.config.ThreatIntelProperties;
import com.audit.detection.AlertSuppressionService;
import com.audit.concurrent.ThreadPoolManager;
import com.audit.entity.AlertEvent;
import com.audit.entity.IocHit;
import com.audit.entity.ThreatFeed;
import com.audit.entity.ThreatIoc;
import com.audit.mapper.IocHitMapper;
import com.audit.mapper.SecurityRuleMapper;
import com.audit.mapper.ThreatFeedMapper;
import com.audit.mapper.ThreatIocMapper;
import com.audit.mybatis.IdGen;
import com.audit.security.SsrfSafeHttpClient;
import com.audit.service.AlertService;
import com.audit.threatintel.matcher.IocMatcher;
import com.audit.threatintel.parser.FeedParser;
import com.audit.threatintel.parser.JsonFeedParser;
import com.audit.threatintel.parser.MispFeedParser;
import com.audit.threatintel.parser.TaxiiFeedParser;
import com.audit.threatintel.parser.PlainListParser;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

/**
 * 威胁情报服务：IOC 匹配提权、缓存刷新、情报源拉取、批量导入、命中统计与 ATT&CK 覆盖度。
 *
 * <p>安全要点：
 * <ul>
 *   <li>情报源拉取一律走 {@link SsrfSafeHttpClient}（防 DNS rebinding / SSRF）。</li>
 *   <li>匹配引擎用内存不可变快照，热路径不查库。</li>
 *   <li>提权告警去重键失败时释放占位，避免窗口内同类告警永久丢失（与规则引擎一致）。</li>
 *   <li>所有外部响应解析有长度/条数上限，防止恶意超大响应打垮内存。</li>
 * </ul>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class ThreatIntelService {

    private final ThreatIntelProperties props;
    private final ThreatIocMapper iocMapper;
    private final ThreatFeedMapper feedMapper;
    private final IocHitMapper hitMapper;
    private final SecurityRuleMapper ruleMapper;
    private final AlertService alertService;
    private final RedisTemplate<String, Object> redisTemplate;
    private final IocMatcher matcher = new IocMatcher();
    private final ThreadPoolManager poolManager;
    /** R2 误报治理：抑制规则匹配（命中则只留痕不提权） */
    private final AlertSuppressionService suppressionService;
    /** R2 情报回溯：新 IOC 入库后对近 N 天日志回溯命中 */
    private final RetroHuntService retroHuntService;
    /** SEC-02：鉴权头加解密与存量迁移 */
    private final ThreatFeedSecretService feedSecretService;

    /** PERF-05：IOC 批量 upsert 每批条数 */
    private static final int IOC_BATCH_SIZE = 500;

    /** BUG-08：拉取结果替换旧数据在事务内执行；单测手工构造时可为 null（直接执行） */
    @Autowired(required = false)
    TransactionTemplate txTemplate;

    private final Map<String, FeedParser> parsers = Map.of(
            "text", new PlainListParser(),
            "csv", new PlainListParser(),
            "json", new JsonFeedParser(),
            "misp", new MispFeedParser(),
            "taxii", new TaxiiFeedParser()
    );

    @PostConstruct
    public void init() {
        refreshCache();
        log.info("威胁情报引擎初始化: enabled={}, minConfidence={}, 缓存IOC={}",
                props.isEnabled(), props.getMinConfidence(), matcher.size());
    }

    /** 从数据库全量重建匹配缓存（供定时刷新与手动触发） */
    public int refreshCache() {
        try {
            List<ThreatIoc> iocs = iocMapper.selectAllEnabled();
            matcher.refresh(iocs, props.getMinConfidence());
            return iocs == null ? 0 : iocs.size();
        } catch (Exception e) {
            log.warn("威胁情报缓存刷新失败（DB可能尚未初始化）: {}", e.getMessage());
            matcher.refresh(Collections.emptyList(), props.getMinConfidence());
            return 0;
        }
    }

    public int cacheSize() {
        return matcher.size();
    }

    /**
     * 对归一化日志做 IOC 匹配与提权。热路径，异步调用，不抛异常到调用方。
     *
     * @param record 归一化记录（含 sourceIp/destIp/userName/hostName/url/message/rawMessage）
     * @return 命中数量（0 表示未命中）
     */
    public int onLog(Map<String, Object> record) {
        if (!props.isEnabled() || record == null) return 0;
        Map<String, Set<String>> candidates = extractCandidates(record);
        if (candidates.isEmpty()) return 0;
        List<IocMatcher.Match> matches;
        try {
            matches = matcher.match(candidates);
        } catch (Exception e) {
            log.debug("IOC 匹配异常: {}", e.getMessage());
            return 0;
        }
        if (matches == null || matches.isEmpty()) return 0;

        int raised = 0;
        for (IocMatcher.Match m : matches) {
            try {
                if (processHit(m, record)) raised++;
            } catch (Exception e) {
                log.debug("IOC 命中处理异常: {}", e.getMessage());
            }
        }
        return raised;
    }

    /** 从归一化记录抽取候选值，按类型分组 */
    Map<String, Set<String>> extractCandidates(Map<String, Object> record) {
        Map<String, Set<String>> out = new HashMap<>();
        for (String field : props.getMatchFields()) {
            Object v = record.get(field);
            if (v == null) continue;
            String s = String.valueOf(v).trim();
            if (s.isEmpty()) continue;
            String type = fieldType(field, s);
            if (type == null) continue;
            out.computeIfAbsent(type, k -> new LinkedHashSet<>()).add(s);
        }
        // 原始报文里出现的 URL 也作为候选（提取 host 做域名匹配）
        Object raw = record.get("rawMessage");
        if (raw != null && raw instanceof String rs && rs.length() <= 4096) {
            java.util.regex.Matcher um = java.util.regex.Pattern
                    .compile("https?://[a-zA-Z0-9.-]+").matcher(rs);
            while (um.find()) {
                out.computeIfAbsent("url", k -> new LinkedHashSet<>()).add(um.group());
            }
        }
        return out;
    }

    private String fieldType(String field, String value) {
        return switch (field) {
            case "sourceIp", "destIp" -> "ip";
            case "hostName" -> "domain";
            case "userName" -> null; // 账号需显式以 IOC 形式导入，这里不做通用匹配避免误报
            case "url" -> "url";
            default -> IocNormalizer.detectType(value);
        };
    }

    /** 处理单条命中：留痕 + 按阈值/去重提权告警 */
    private boolean processHit(IocMatcher.Match m, Map<String, Object> record) {
        ThreatIoc ioc = m.ioc();
        int confidence = ioc.getConfidence() == null ? 0 : ioc.getConfidence();
        int severity = ioc.getSeverity() == null ? 3 : ioc.getSeverity();
        int risk = Math.min(100, confidence + severity * 5);

        String dedupKey = "ioc:hit:" + ioc.getId() + ":" + str(record.get("eventId"));
        Boolean first = redisTemplate.opsForValue()
                .setIfAbsent(dedupKey, "1", props.getDedupWindowSeconds(), TimeUnit.SECONDS);
        boolean deduped = !Boolean.TRUE.equals(first);

        IocHit hit = new IocHit();
        hit.setIocId(ioc.getId());
        hit.setIocType(ioc.getIocType());
        hit.setIocValue(m.hitValue());
        hit.setEventId(str(record.get("eventId")));
        hit.setSourceIp(str(record.get("sourceIp")));
        hit.setDestIp(str(record.get("destIp")));
        hit.setUserName(str(record.get("userName")));
        hit.setHostName(str(record.get("hostName")));
        hit.setHitField(m.hitValue());
        hit.setRiskScore(risk);
        hit.setDedup(deduped ? 1 : 0);
        hit.setEventTime(nowOr(record.get("logTime")));
        hitMapper.insert(hit);

        // R2 误报治理：命中抑制规则时仍保留 ioc_hit 取证记录，但不提权告警
        boolean suppressed = false;
        try {
            suppressed = suppressionService.isSuppressed(null, "IOC-" + ioc.getIocType(),
                    str(record.get("sourceIp")), str(record.get("userName")), str(record.get("hostName")));
        } catch (Exception e) {
            log.debug("抑制规则匹配异常: {}", e.getMessage());
        }
        if (suppressed || confidence < props.getMinConfidence() || risk < props.getMinRiskScore() || deduped) {
            return false;
        }

        try {
            AlertEvent alert = new AlertEvent();
            alert.setEventId(UUID.randomUUID().toString().replace("-", ""));
            alert.setAlertTitle("威胁情报命中：" + m.hitValue());
            alert.setAlertType(props.getAlertType());
            alert.setThreatLevel(severity);
            alert.setRuleId(null);
            alert.setRuleName("IOC-" + ioc.getIocType());
            alert.setSourceIp(str(record.get("sourceIp")));
            alert.setDestIp(str(record.get("destIp")));
            alert.setUserName(str(record.get("userName")));
            alert.setAssetName(str(record.get("hostName")));
            alert.setRiskScore(risk);
            alert.setRawMessage(truncate(str(record.get("rawMessage")), 500));
            alert.setEventTime(nowOr(record.get("logTime")));
            alert.setStatus(0);
            alertService.createAlert(alert);
            hit.setAlertId(null);
            try { hitMapper.updateById(hit); } catch (Exception ignored) { }
            iocMapper.incrementHit(ioc.getId(), LocalDateTime.now());
            return true;
        } catch (Exception e) {
            // 与规则引擎一致：提权失败则释放去重占位，避免窗口内永久丢失
            try { redisTemplate.delete(dedupKey); } catch (Exception ignored) { }
            throw e;
        }
    }

    /** 批量导入 IOC（手动 CSV/STIX/纯文本） */
    public int importIocs(String content, String format, String type, String source, String tactic) {
        if (content != null && content.getBytes(StandardCharsets.UTF_8).length > props.getMaxImportBytes()) {
            throw new IllegalArgumentException("导入内容超过上限 " + props.getMaxImportBytes() + " 字节");
        }
        FeedParser parser = parsers.get(format == null ? "text" : format.toLowerCase(Locale.ROOT));
        if (parser == null) throw new IllegalArgumentException("不支持的导入格式: " + format);
        List<ThreatIoc> iocs = parser.parse(content, type, source == null ? "manual" : source);
        return importParsedIocs(iocs, tactic);
    }

    /** PERF-05：已解析 IOC 列表去重 + 上限截断 + 分批 upsert（供外部分页客户端复用） */
    public int importParsedIocs(List<ThreatIoc> iocs, String tactic) {
        boolean[] truncated = {false};
        List<ThreatIoc> prepared = prepareIocs(iocs, tactic, truncated);
        if (truncated[0]) {
            log.warn("IOC 导入超过单次上限 {} 条，已截断 truncated", props.getMaxIocsPerPull());
        }
        int saved = upsertInBatches(prepared);
        refreshCache();
        return saved;
    }

    /** HashSet 去重（O(N)）+ 归一化 + 上限截断，替代全量 list.contains 的 O(N²) 去重 */
    private List<ThreatIoc> prepareIocs(List<ThreatIoc> raw, String tactic, boolean[] truncatedOut) {
        if (raw == null || raw.isEmpty()) return List.of();
        int max = Math.max(1, props.getMaxIocsPerPull());
        Set<String> seen = new HashSet<>();
        List<ThreatIoc> out = new ArrayList<>(Math.min(raw.size(), max));
        boolean truncated = false;
        for (ThreatIoc src : raw) {
            if (src == null) continue;
            String type = src.getIocType() == null ? null : src.getIocType().trim().toLowerCase(Locale.ROOT);
            String value = src.getIocValue();
            if (type == null || type.isEmpty() || value == null || value.isBlank()) continue;
            value = "domain".equals(type) ? IocNormalizer.normalizeDomain(value) : IocNormalizer.normalize(value);
            if (value == null || value.isEmpty()) continue;
            if (!seen.add(type + "|" + value)) continue;
            if (out.size() >= max) {
                truncated = true;
                break;
            }
            src.setIocType(type);
            src.setIocValue(value);
            if (tactic != null && !tactic.isBlank() && AttackTactic.validTactic(tactic)) {
                src.setAttackTactic(tactic);
            }
            if (src.getEnabled() == null) src.setEnabled(1);
            if (src.getConfidence() == null) src.setConfidence(50);
            if (src.getSeverity() == null) src.setSeverity(3);
            out.add(src);
        }
        if (truncatedOut != null && truncatedOut.length > 0) truncatedOut[0] = truncated;
        return out;
    }

    /** 每 500 条一批执行多行 upsert，避免逐条 SQL 往返 */
    private int upsertInBatches(List<ThreatIoc> iocs) {
        if (iocs == null || iocs.isEmpty()) return 0;
        int saved = 0;
        for (int from = 0; from < iocs.size(); from += IOC_BATCH_SIZE) {
            int to = Math.min(iocs.size(), from + IOC_BATCH_SIZE);
            List<ThreatIoc> batch = new ArrayList<>(iocs.subList(from, to));
            long[] ids = IdGen.nextIds(batch.size());
            for (int i = 0; i < batch.size(); i++) {
                if (batch.get(i).getId() == null) batch.get(i).setId(ids[i]);
            }
            iocMapper.upsertBatch(batch);
            saved += batch.size();
        }
        return saved;
    }

    /** 新增单条 IOC（页面 CRUD） */
    public boolean addIoc(ThreatIoc ioc) {
        if (ioc == null || ioc.getIocType() == null || ioc.getIocValue() == null) return false;
        String type = ioc.getIocType().toLowerCase(Locale.ROOT);
        String value = "domain".equals(type)
                ? IocNormalizer.normalizeDomain(ioc.getIocValue())
                : IocNormalizer.normalize(ioc.getIocValue());
        if (value == null || value.isEmpty()) return false;
        ioc.setIocType(type);
        ioc.setIocValue(value);
        if (ioc.getId() == null) ioc.setId(IdGen.nextId());
        if (ioc.getEnabled() == null) ioc.setEnabled(1);
        iocMapper.upsert(ioc);
        refreshCache();
        // R2：新 IOC 入库后异步回溯近 N 天日志命中（失败只记日志，不影响入库）
        if (props.isRetroHuntAuto()) {
            try {
                retroHuntService.huntAsync(List.of(ioc), props.getRetroHuntDays());
            } catch (Exception e) {
                log.warn("IOC 回溯任务提交失败: {}", e.getMessage());
            }
        }
        return true;
    }

    /** 拉取单个启用的情报源（全走 SsrfSafeHttpClient）；空结果默认不清空旧数据 */
    public int pullFeed(String feedCode) {
        return pullFeed(feedCode, false);
    }

    /** 兼容别名：刷新单个情报源（默认不允许空结果清空旧数据） */
    public int refreshFeed(String feedCode) {
        return pullFeed(feedCode, false);
    }

    /**
     * 拉取单个启用的情报源。
     *
     * <p>BUG-08：先完整拉取并解析校验，再在事务内替换旧数据；解析失败/超时/HTTP 错误均保留旧数据。
     * 空结果默认记 SKIPPED 并保留旧数据，仅显式 {@code allowEmpty=true} 时才清空。</p>
     */
    public int pullFeed(String feedCode, boolean allowEmpty) {
        ThreatFeed feed = feedMapper.selectByCode(feedCode);
        if (feed == null) throw new IllegalArgumentException("情报源不存在: " + feedCode);
        if (feed.getEnabled() == null || feed.getEnabled() != 1) {
            feedMapper.updatePullResult(feed.getId(), LocalDateTime.now(), "SKIPPED", 0);
            return 0;
        }
        if (feed.getFeedUrl() == null || feed.getFeedUrl().isBlank()) {
            feedMapper.updatePullResult(feed.getId(), LocalDateTime.now(), "FAILED", 0);
            throw new IllegalArgumentException("情报源未配置地址");
        }
        Map<String, String> headers = new HashMap<>();
        feedSecretService.migrateIfPlaintext(feed);
        String authPlain = feedSecretService.reveal(feed.getAuthHeader());
        if (authPlain != null && !authPlain.isBlank()) {
            // 约定格式："Header-Name: value"，仅允许一个冒号分隔的安全头
            int idx = authPlain.indexOf(':');
            if (idx > 0) {
                headers.put(authPlain.substring(0, idx).trim(),
                        authPlain.substring(idx + 1).trim());
            }
        }
        String sourceTag = feedCode.toLowerCase(Locale.ROOT);
        try {
            SsrfSafeHttpClient.HttpResult result = SsrfSafeHttpClient.request(
                    feed.getFeedUrl(), "GET", null, headers,
                    props.getPullTimeoutMs(), props.getMaxImportBytes());
            if (result.statusCode() < 200 || result.statusCode() >= 300) {
                feedMapper.updatePullResult(feed.getId(), LocalDateTime.now(), "FAILED", 0);
                throw new IllegalStateException("情报源返回 HTTP " + result.statusCode());
            }
            String format = feed.getFeedFormat() == null ? "text" : feed.getFeedFormat().toLowerCase(Locale.ROOT);
            FeedParser parser = parsers.get(format);
            if (parser == null) throw new IllegalArgumentException("不支持的情报格式: " + format);
            // 先完整解析校验：解析异常（FeedParseException）直接失败，旧数据保持不动
            List<ThreatIoc> parsed = parser.parse(result.body(), feed.getIocType(), sourceTag);
            boolean[] truncated = {false};
            List<ThreatIoc> prepared = prepareIocs(parsed, null, truncated);
            if (prepared.isEmpty() && !allowEmpty) {
                log.info("情报源 {} 解析结果为空，保留旧数据（allowEmpty=false）", feedCode);
                feedMapper.updatePullResult(feed.getId(), LocalDateTime.now(), "SKIPPED", 0);
                return 0;
            }
            // 事务内替换旧数据：删除或写入任一步失败整体回滚，旧数据保持可用
            Integer saved = inTx(() -> {
                iocMapper.deleteBySource(sourceTag);
                return upsertInBatches(prepared);
            });
            int count = saved == null ? 0 : saved;
            refreshCache();
            if (truncated[0]) {
                log.warn("情报源 {} 拉取结果超过单次上限 {} 条，已截断 truncated", feedCode, props.getMaxIocsPerPull());
            }
            feedMapper.updatePullResult(feed.getId(), LocalDateTime.now(),
                    truncated[0] ? "TRUNCATED" : "OK", count);
            return count;
        } catch (Exception e) {
            feedMapper.updatePullResult(feed.getId(), LocalDateTime.now(), "FAILED", 0);
            throw e;
        }
    }

    /** 事务模板执行；无事务模板（单测手工构造）时直接执行 */
    private Integer inTx(Supplier<Integer> work) {
        TransactionTemplate tt = txTemplate;
        if (tt == null) return work.get();
        return tt.execute(status -> work.get());
    }

    /** 拉取全部启用的情报源（异步，供定时任务调用） */
    public void pullAllEnabled() {
        if (!props.isFeedPullEnabled()) return;
        List<ThreatFeed> feeds = feedMapper.selectEnabled();
        if (feeds == null) return;
        for (ThreatFeed feed : feeds) {
            poolManager.getWritePool().submit(() -> {
                try { pullFeed(feed.getFeedCode()); }
                catch (Exception e) { log.warn("情报源拉取失败 {}: {}", feed.getFeedCode(), e.getMessage()); }
            });
        }
    }

    /** 命中与覆盖度统计 */
    public Map<String, Object> overview() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("enabled", props.isEnabled());
        out.put("cachedIocs", matcher.size());
        out.put("minConfidence", props.getMinConfidence());
        Map<String, Object> hits = hitMapper.stats();
        out.putAll(hits == null ? Map.of() : hits);
        out.put("iocByType", iocMapper.countByType());
        out.put("attackCoverage", attackCoverage());
        return out;
    }

    /** ATT&CK 战术覆盖度：规则数 + IOC 数按战术聚合 */
    public List<Map<String, Object>> attackCoverage() {
        Map<String, Integer> ruleCounts = countMap(ruleMapper.countByTactic());
        Map<String, Integer> iocCounts = countMap(iocMapper.countByTactic());
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map.Entry<String, String> e : AttackTactic.TACTICS.entrySet()) {
            int rules = ruleCounts.getOrDefault(e.getKey(), 0);
            int iocs = iocCounts.getOrDefault(e.getKey(), 0);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("tactic", e.getKey());
            row.put("name", e.getValue());
            row.put("ruleCount", rules);
            row.put("iocCount", iocs);
            row.put("covered", rules > 0 || iocs > 0);
            out.add(row);
        }
        return out;
    }

    private static Map<String, Integer> countMap(List<Map<String, Object>> rows) {
        Map<String, Integer> out = new HashMap<>();
        if (rows == null) return out;
        for (Map<String, Object> r : rows) {
            Object k = r.get("key");
            if (k == null) continue;
            Object c = r.get("cnt");
            int n = c instanceof Number num ? num.intValue() : 0;
            out.put(String.valueOf(k), n);
        }
        return out;
    }

    private static String str(Object o) {
        return o == null ? null : String.valueOf(o);
    }

    private static LocalDateTime nowOr(Object o) {
        if (o instanceof LocalDateTime l) return l;
        if (o instanceof Number n) {
            try {
                return LocalDateTime.ofInstant(
                        java.time.Instant.ofEpochMilli(n.longValue()),
                        java.time.ZoneId.systemDefault());
            } catch (Exception ignored) { }
        }
        return LocalDateTime.now();
    }

    private static String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max);
    }
}
