package com.audit.normalizer.core;

import com.audit.collector.entity.CollectDatasource;
import com.audit.collector.model.NormalizedLogEvent;
import com.audit.normalizer.dp.LogTemplate;
import com.audit.normalizer.dp.TemplateLibrary;
import com.audit.normalizer.model.ParseContext;
import com.audit.normalizer.model.ParseResult;
import com.audit.normalizer.parser.CefLogParser;
import com.audit.normalizer.parser.CsvLogParser;
import com.audit.normalizer.parser.DpTemplateLogParser;
import com.audit.normalizer.parser.GrokLogParser;
import com.audit.normalizer.parser.HuaweiVrpLogParser;
import com.audit.normalizer.parser.IisW3cLogParser;
import com.audit.normalizer.parser.JsonLogParser;
import com.audit.normalizer.parser.KubernetesCriLogParser;
import com.audit.normalizer.parser.KvLogParser;
import com.audit.normalizer.parser.LeefLogParser;
import com.audit.normalizer.parser.MysqlSlowQueryParser;
import com.audit.normalizer.parser.SnmpTrapLogParser;
import com.audit.normalizer.parser.SyslogLogParser;
import com.audit.normalizer.parser.WebAccessLogParser;
import com.audit.normalizer.parser.WindowsEventLogParser;
import com.audit.normalizer.spi.LogParser;
import lombok.extern.slf4j.Slf4j;

import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.temporal.TemporalAccessor;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 【多级解析引擎 + 责任链 + 策略融合】日志范式化核心
 *
 * <p>处理流程：
 * <ol>
 *   <li>按优先级执行解析器（JSON → CEF → LEEF → Syslog → Grok → KV → CSV → DP 模板）；</li>
 *   <li>以「预判分 × 解析置信度」选择主解析器，并融合次级解析器字段（如 Syslog 头 + KV 体）；</li>
 *   <li>通过 200+ 维度字典把厂商私有字段名收敛到规范维度；</li>
 *   <li>无高置信度结果时学习 DP 模板并为原始日志生成不可篡改水印，标记 UNRECOGNIZED 留存。</li>
 * </ol></p>
 *
 * <p>引擎本身无共享可变状态（模板库除外，已做并发控制），可被采集线程池并发调用。</p>
 */
@Slf4j
public final class NormalizationEngine {

    public static final String PARSER_VERSION = "1.1";
    private static final int MAX_TEXT = 16000;
    private static final int MAX_DIMENSIONS = 160;
    private static final int MAX_ATTRIBUTES = 64;
    /** 主解析器足够可信时提前结束责任链，避免无谓正则/DP 开销 */
    private static final double EARLY_ACCEPT = 0.82;
    /** 次级解析结果融合阈值 */
    private static final double MERGE_THRESHOLD = 0.45;
    /** 低于该质量视为无有效解析，需要学习模板并打水印 */
    private static final double LEARN_THRESHOLD = 0.6;

    private static final Pattern KV = Pattern.compile(
            "([A-Za-z_][A-Za-z0-9_.-]{0,31})\\s*[=:]\\s*(\"[^\"]{0,256}\"|'[^']{0,256}'|[^\\s,;&|]{1,256})");

    /** syslog 包裹头：<PRI>MMM d [yyyy] HH:mm:ss 主机名（剥离后对载荷做二次分发） */
    private static final Pattern SYSLOG_WRAPPER = Pattern.compile(
            "^<\\d{1,3}>[A-Z][a-z]{2}\\s+\\d{1,2}(?:\\s+\\d{4})?\\s+\\d{2}:\\d{2}:\\d{2}\\s+\\S+\\s*");

    private static volatile NormalizationEngine instance;

    private volatile List<LogParser> chain;
    private final TemplateLibrary templates;
    private final WatermarkService watermark;

    private NormalizationEngine() {
        this.templates = new TemplateLibrary(2048);
        this.watermark = new WatermarkService(null);
        this.chain = builtinChain();
    }

    private List<LogParser> builtinChain() {
        return List.of(
                new JsonLogParser(),
                new CefLogParser(),
                new LeefLogParser(),
                // 协议/设备专用格式：先于通用 Syslog 解析，避免设备专有字段被通用头覆盖
                new SnmpTrapLogParser(),
                new WindowsEventLogParser(),
                new KubernetesCriLogParser(),
                new WebAccessLogParser(),
                new IisW3cLogParser(),
                new MysqlSlowQueryParser(),
                new SyslogLogParser(),
                new HuaweiVrpLogParser(),
                new GrokLogParser(),
                new KvLogParser(),
                new CsvLogParser(),
                new DpTemplateLogParser(templates)
        );
    }

    /**
     * 注册外部 SPI 解析器插件（由 ParserPluginLoader 在 Spring 启动时调用）。
     * 插件按 order() 插入责任链；与内置解析器同名的插件被忽略，避免改变既有行为。
     */
    public static void configurePlugins(List<LogParser> plugins) {
        if (plugins == null || plugins.isEmpty()) return;
        NormalizationEngine engine = getInstance();
        java.util.Set<String> builtins = engine.chain.stream().map(LogParser::name).collect(java.util.stream.Collectors.toSet());
        List<LogParser> merged = new ArrayList<>(engine.chain);
        for (LogParser p : plugins) {
            if (p == null || builtins.contains(p.name())) continue;
            merged.add(p);
        }
        merged.sort(Comparator.comparingInt(LogParser::order));
        engine.chain = List.copyOf(merged);
        log.info("范式化解析器责任链已加载 {} 个 SPI 实现（含外部插件 {} 个）",
                engine.chain.size(), merged.size() - builtins.size());
    }

    /** 当前责任链快照（只读，便于测试与诊断） */
    public List<LogParser> parsers() {
        return chain;
    }

    public static NormalizationEngine getInstance() {
        NormalizationEngine current = instance;
        if (current == null) {
            synchronized (NormalizationEngine.class) {
                current = instance;
                if (current == null) {
                    current = new NormalizationEngine();
                    instance = current;
                }
            }
        }
        return current;
    }

    /** Spring 启动时注入 audit.secret-key，用于 HMAC 水印 */
    public static void configureSecret(String secretKey) {
        getInstance().watermark.setSecret(secretKey);
    }

    /** 归一化入口（兼容原 LogNormalizer.normalize 签名） */
    public NormalizedLogEvent normalize(String raw, CollectDatasource ds, String sourceIp) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String text = raw.length() > MAX_TEXT ? raw.substring(0, MAX_TEXT) : raw;
        ParseContext context = new ParseContext(text, ds, sourceIp);

        List<Scored> scored = new ArrayList<>(chain.size());
        Scored best = null;
        for (LogParser parser : chain) {
            double pre;
            try {
                pre = parser.score(context);
            } catch (Exception e) {
                pre = 0;
            }
            if (pre <= 0) {
                continue;
            }
            ParseResult parsed;
            try {
                parsed = parser.parse(context);
            } catch (Exception e) {
                log.debug("解析器 {} 处理失败: {}", parser.name(), e.getMessage());
                continue;
            }
            if (parsed == null) {
                continue;
            }
            double quality = pre * clamp01(parsed.getConfidence());
            Scored item = new Scored(parsed, quality);
            scored.add(item);
            if (best == null || quality > best.quality()) {
                best = item;
            }
            if (quality >= EARLY_ACCEPT) {
                break;
            }
        }

        // Syslog 包裹载荷二次分发：剥离 <PRI>时间戳 主机名 后，若载荷能被更专业的解析器
        // 识别（SNMP Trap / Web 访问 / IIS / 慢查询等），优先采用载荷解析结果，
        // 头部主机名/严重级等由融合阶段从 syslog 结果补齐，避免通用 syslog 解析器抢占
        Matcher wrapper = SYSLOG_WRAPPER.matcher(text);
        if (wrapper.find()) {
            String payload = text.substring(wrapper.end()).trim();
            if (payload.length() >= 15) {
                Scored payloadBest = bestOf(new ParseContext(payload, ds, sourceIp));
                if (payloadBest != null && payloadBest.quality() >= Math.max(0.3,
                        (best == null ? 0 : best.quality()) - 0.05)) {
                    scored.add(payloadBest);
                    best = payloadBest;
                    log.debug("载荷二次分发: {} 接管 (quality={})",
                            payloadBest.result().getParserName(), payloadBest.quality());
                }
            }
        }

        boolean learned = false;
        if (best == null || (best.quality() < LEARN_THRESHOLD
                && !best.result().getParserName().startsWith("dp-"))) {
            LogTemplate template = templates.learn(text);
            learned = true;
            if (best == null) {
                Map<String, Object> fields = new LinkedHashMap<>();
                if (template != null) {
                    fields.put("template_id", template.id());
                }
                best = new Scored(ParseResult.of("raw", 0.2, fields), 0.2);
                scored.add(best);
            } else if (template != null) {
                best.result().safeFields().putIfAbsent("template_id", template.id());
            }
        }

        // 多级融合：主解析器字段无条件保留，其余按质量降序补充
        Map<String, Object> merged = new LinkedHashMap<>(best.result().safeFields());
        scored.sort(Comparator.comparingDouble(Scored::quality).reversed());
        for (Scored item : scored) {
            if (item == best || item.quality() < MERGE_THRESHOLD) {
                continue;
            }
            item.result().safeFields().forEach(merged::putIfAbsent);
        }

        String parserName = best.result().getParserName();
        String status = statusOf(best.result(), learned);
        Map<String, Object> dimensions = buildDimensions(merged);
        NormalizedLogEvent event = toEvent(merged, dimensions, ds, sourceIp, text,
                best.result().getMessage(), best.result().getLogType());
        event.setParserName(parserName);
        event.setParseStatus(status);
        event.setWatermark(watermark.mark(text, parserName, event.getLogTime()));
        NormalizationStats.get().record(parserName, status);
        return event;
    }

    /** 对文本跑一遍责任链，返回质量最高的解析结果（载荷二次分发用） */
    private Scored bestOf(ParseContext ctx) {
        Scored best = null;
        for (LogParser parser : chain) {
            double pre;
            try {
                pre = parser.score(ctx);
            } catch (Exception e) {
                pre = 0;
            }
            if (pre <= 0) {
                continue;
            }
            ParseResult parsed;
            try {
                parsed = parser.parse(ctx);
            } catch (Exception e) {
                continue;
            }
            if (parsed == null) {
                continue;
            }
            double quality = pre * clamp01(parsed.getConfidence());
            if (best == null || quality > best.quality()) {
                best = new Scored(parsed, quality);
            }
            if (best.quality() >= EARLY_ACCEPT) {
                break;
            }
        }
        return best;
    }

    /** 结构化 Map（HTTP JSON / JDBC 行 / Agent 上报 / 云日志）转统一事件 */
    public NormalizedLogEvent fromMap(Map<String, Object> map, CollectDatasource ds, String sourceIp,
                                      String rawFallback) {
        if (map == null) {
            return null;
        }
        String raw = firstNonBlank(str(pick(map, "raw_message", "raw", "original")), rawFallback);
        Map<String, Object> dimensions = buildDimensions(map);
        NormalizedLogEvent event = toEvent(map, dimensions, ds, sourceIp, rawFallback, null, null);
        event.setParserName("structured-map");
        event.setParseStatus("PARSED");
        event.setWatermark(watermark.mark(firstNonBlank(raw, String.valueOf(map)),
                "structured-map", event.getLogTime()));
        NormalizationStats.get().record("structured-map", "PARSED");
        return event;
    }

    /** key=value 串解析（保留原 LogNormalizer 公开 API） */
    public NormalizedLogEvent fromKeyValue(String text, CollectDatasource ds, String sourceIp) {
        if (text == null || text.isBlank()) {
            return null;
        }
        Map<String, Object> fields = new LinkedHashMap<>();
        Matcher matcher = KV.matcher(text);
        int count = 0;
        while (matcher.find() && count < MAX_ATTRIBUTES) {
            String key = matcher.group(1);
            if (!fields.containsKey(key)) {
                fields.put(key, stripQuotes(matcher.group(2)));
                count++;
            }
        }
        if (fields.isEmpty()) {
            return null;
        }
        fields.putIfAbsent("message", text);
        Map<String, Object> dimensions = buildDimensions(fields);
        NormalizedLogEvent event = toEvent(fields, dimensions, ds, sourceIp, text, null, null);
        event.setParserName("kv");
        event.setParseStatus("PARSED");
        event.setWatermark(watermark.mark(text, "kv", event.getLogTime()));
        NormalizationStats.get().record("kv", "PARSED");
        return event;
    }

    /** 运行指标 + 模板库概览 + 维度字典概览 */
    public Map<String, Object> stats() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("parserVersion", PARSER_VERSION);
        result.put("parsers", chain.stream().map(LogParser::name).toList());
        result.put("dimensionDictionary", DimensionDictionary.overview());
        result.put("templateLibrary", templates.stats());
        result.put("parseStats", NormalizationStats.get().snapshot());
        return result;
    }

    private record Scored(ParseResult result, double quality) {
    }

    private String statusOf(ParseResult best, boolean learned) {
        String parser = best.getParserName();
        if ("raw".equals(parser)) {
            return "UNRECOGNIZED";
        }
        if (parser.startsWith("dp-")) {
            return "PARTIAL";
        }
        if (best.getConfidence() >= 0.65) {
            return "PARSED";
        }
        if (best.getConfidence() >= 0.4) {
            return "PARTIAL";
        }
        return learned ? "UNRECOGNIZED" : "PARTIAL";
    }

    /**
     * 统一字段映射（沿用既有 LogNormalizer 语义，并增加维度兜底与端口/协议映射）
     */
    private NormalizedLogEvent toEvent(Map<String, Object> fields, Map<String, Object> dimensions,
                                       CollectDatasource ds, String sourceIp, String rawFallback,
                                       String messageOverride, String logTypeOverride) {
        // 一次性构建小写字段索引：每个字段取别名时不再对整张 map 做 equalsIgnoreCase 扫描
        Map<String, Object> lower = lowerIndex(fields);
        String message = firstNonBlank(
                str(pickIndexed(fields, lower, "message", "msg", "content", "log", "body", "event_message", "raw_message")),
                messageOverride);
        String raw = str(pickIndexed(fields, lower, "raw_message", "raw", "original"));

        Map<String, Object> attributes = new LinkedHashMap<>();
        for (Map.Entry<String, Object> entry : fields.entrySet()) {
            if (attributes.size() >= MAX_ATTRIBUTES) {
                break;
            }
            Object value = entry.getValue();
            attributes.put(entry.getKey(),
                    value instanceof Map || value instanceof Collection ? String.valueOf(value) : value);
        }

        Integer threat = intOrNull(pickIndexed(fields, lower, "threat_level", "threatLevel", "severity", "level", "risk_level"));
        if (threat == null) {
            threat = intOrNull(dimensions.get("threat_level"));
        }
        Integer risk = intOrNull(pickIndexed(fields, lower, "risk_score", "riskScore", "risk"));
        if (risk == null) {
            risk = intOrNull(dimensions.get("risk_score"));
        }

        return NormalizedLogEvent.builder()
                // 幂等入口：保留上游事件 ID，配合 audit_log.uk_event_id 实现重投去重
                .eventId(firstNonBlank(str(pickIndexed(fields, lower, "event_id", "eventId", "eventid")),
                        str(dimensions.get("event_id"))))
                .logTime(time(pickIndexed(fields, lower, "log_time", "logTime", "timestamp", "time", "event_time", "create_time")))
                .logType(firstNonBlank(logTypeOverride,
                        str(pickIndexed(fields, lower, "log_type", "logType")),
                        ds == null ? "custom" : logType(ds)))
                .vendor(firstNonBlank(str(pickIndexed(fields, lower, "vendor", "manufacturer", "brand")),
                        ds == null ? null : ds.getVendor()))
                .product(firstNonBlank(str(pickIndexed(fields, lower, "product", "app", "program")),
                        ds == null ? null : ds.getProduct()))
                .model(firstNonBlank(str(pickIndexed(fields, lower, "model", "device_model")),
                        ds == null ? null : ds.getModel()))
                .eventName(str(pickIndexed(fields, lower, "event_name", "eventName", "action", "operation", "event")))
                .eventCategory(str(pickIndexed(fields, lower, "event_category", "eventCategory", "category", "type")))
                .sourceIp(firstNonBlank(str(pickIndexed(fields, lower, "source_ip", "sourceIp", "src_ip", "srcIp", "cip", "client_ip")),
                        str(dimensions.get("source_ip")), sourceIp))
                .destIp(firstNonBlank(str(pickIndexed(fields, lower, "dest_ip", "destIp", "dst_ip", "dstIp", "destination_ip")),
                        str(dimensions.get("dest_ip"))))
                .sourcePort(firstNonNull(intOrNull(pickIndexed(fields, lower, "source_port", "sourcePort", "src_port", "sport")),
                        intOrNull(dimensions.get("source_port"))))
                .destPort(firstNonNull(intOrNull(pickIndexed(fields, lower, "dest_port", "destPort", "dst_port", "dport")),
                        intOrNull(dimensions.get("dest_port"))))
                .protocol(firstNonBlank(str(pickIndexed(fields, lower, "protocol", "proto", "transport")),
                        str(dimensions.get("protocol")), ds == null ? null : ds.getProtocol()))
                .userName(firstNonBlank(str(pickIndexed(fields, lower, "user_name", "userName", "user", "username", "account", "operator")),
                        str(dimensions.get("user_name"))))
                .hostName(firstNonBlank(str(pickIndexed(fields, lower, "host_name", "hostName", "hostname", "host")),
                        str(dimensions.get("host_name")), ds == null ? null : ds.getHost()))
                .threatLevel(threat == null ? null : clamp(threat, 1, 5))
                .riskScore(risk)
                .message(firstNonBlank(message, raw, rawFallback))
                .rawMessage(firstNonBlank(raw, rawFallback, message))
                .geoCountry(firstNonBlank(str(pickIndexed(fields, lower, "geo_country", "geoCountry", "country")),
                        str(dimensions.get("source_country"))))
                .geoCity(firstNonBlank(str(pickIndexed(fields, lower, "geo_city", "geoCity", "city")),
                        str(dimensions.get("source_city"))))
                .datasource(firstNonBlank(str(pickIndexed(fields, lower, "datasource", "source_name")),
                        ds == null ? null : ds.getSourceName()))
                .dimensions(dimensions)
                .attributes(attributes)
                .build();
    }

    /** 把原始字段收敛成 200+ 规范维度（去重、限长、限数量） */
    private Map<String, Object> buildDimensions(Map<String, Object> fields) {
        Map<String, Object> dimensions = new LinkedHashMap<>();
        if (fields == null) {
            return dimensions;
        }
        for (Map.Entry<String, Object> entry : fields.entrySet()) {
            if (dimensions.size() >= MAX_DIMENSIONS) {
                break;
            }
            String canonical = DimensionDictionary.canonical(entry.getKey());
            if (canonical == null || dimensions.containsKey(canonical)) {
                continue;
            }
            Object value = normalizeValue(entry.getValue());
            if (value == null) {
                continue;
            }
            if (value instanceof String s && s.isBlank()) {
                continue;
            }
            dimensions.put(canonical, value);
        }
        return dimensions;
    }

    private static Object normalizeValue(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof Map || value instanceof Collection) {
            String text = String.valueOf(value);
            return text.length() > 1024 ? text.substring(0, 1024) : text;
        }
        if (value instanceof TemporalAccessor) {
            return value.toString();
        }
        if (value instanceof String text) {
            String trimmed = text.trim();
            if (trimmed.isEmpty()) {
                return null;
            }
            return trimmed.length() > 1024 ? trimmed.substring(0, 1024) : trimmed;
        }
        return value;
    }

    @SuppressWarnings("unchecked")
    private static Object pick(Map<String, Object> map, String... keys) {
        Object direct = pickDirect(map, keys);
        if (direct != null) {
            return direct;
        }
        for (String key : keys) {
            for (Map.Entry<String, Object> entry : map.entrySet()) {
                if (entry.getKey().equalsIgnoreCase(key) && entry.getValue() != null) {
                    return entry.getValue();
                }
            }
        }
        return null;
    }

    /** 直连命中（大多数解析器输出的键已是标准写法，可跳过大小写扫描） */
    private static Object pickDirect(Map<String, Object> map, String... keys) {
        for (String key : keys) {
            Object value = map.get(key);
            if (value != null && !"".equals(value)) {
                return value;
            }
        }
        return null;
    }

    /** 大小写无关索引：一次构建，多次 O(1) 取别名 */
    private static Map<String, Object> lowerIndex(Map<String, Object> map) {
        Map<String, Object> index = new HashMap<>(map.size() * 2);
        for (Map.Entry<String, Object> entry : map.entrySet()) {
            if (entry.getKey() != null && entry.getValue() != null) {
                index.putIfAbsent(entry.getKey().toLowerCase(Locale.ROOT), entry.getValue());
            }
        }
        return index;
    }

    /** 别名查找：先直连命中，再查小写索引（与原 equalsIgnoreCase 扫描语义一致） */
    private static Object pickIndexed(Map<String, Object> map, Map<String, Object> lower, String... keys) {
        Object direct = pickDirect(map, keys);
        if (direct != null) {
            return direct;
        }
        for (String key : keys) {
            Object hit = lower.get(key.toLowerCase(Locale.ROOT));
            if (hit != null && !"".equals(hit)) {
                return hit;
            }
        }
        return null;
    }

    private static String logType(CollectDatasource ds) {
        String protocol = ds.getProtocol();
        return switch (protocol == null ? "" : protocol) {
            case "SYSLOG_UDP", "SYSLOG_TCP" -> "syslog";
            case "SNMP_TRAP" -> "snmp_trap";
            case "JDBC" -> "database";
            case "WMI" -> "windows";
            case "FTP", "SFTP" -> "file";
            case "KAFKA" -> "kafka";
            case "AGENT" -> "agent";
            case "CLOUD_LOG" -> "cloud";
            default -> "http";
        };
    }

    private static String stripQuotes(String value) {
        if (value == null || value.length() < 2) {
            return value;
        }
        char first = value.charAt(0);
        if ((first == '"' || first == '\'') && value.charAt(value.length() - 1) == first) {
            return value.substring(1, value.length() - 1);
        }
        return value;
    }

    private static String firstNonBlank(String... values) {
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                return value;
            }
        }
        return null;
    }

    private static <T> T firstNonNull(T first, T second) {
        return first != null ? first : second;
    }

    private static String str(Object value) {
        if (value == null) {
            return null;
        }
        String text = String.valueOf(value).trim();
        if (text.isEmpty()) {
            return null;
        }
        return text.length() > 4000 ? text.substring(0, 4000) : text;
    }

    private static Integer intOrNull(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof Number number) {
            return number.intValue();
        }
        try {
            return Integer.valueOf(String.valueOf(value).trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private static Integer clamp(Integer value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }

    private static double clamp01(double value) {
        return Math.max(0, Math.min(1, value));
    }

    /** 时间解析：毫秒/秒时间戳、ISO、yyyy-MM-dd HH:mm:ss、LocalDateTime */
    public static LocalDateTime time(Object value) {
        if (value == null) {
            return LocalDateTime.now();
        }
        if (value instanceof LocalDateTime dateTime) {
            return dateTime;
        }
        if (value instanceof LocalDate date) {
            return date.atStartOfDay();
        }
        if (value instanceof Instant instant) {
            return LocalDateTime.ofInstant(instant, ZoneId.systemDefault());
        }
        try {
            if (value instanceof Number number) {
                long epoch = number.longValue();
                if (epoch < 100000000000L) {
                    epoch = epoch * 1000;
                }
                return LocalDateTime.ofInstant(Instant.ofEpochMilli(epoch), ZoneId.systemDefault());
            }
            String text = String.valueOf(value).trim();
            // 原实现每次 matches 都编译正则；这里用长度+字符判断，结果等价且零分配
            if (isEpochDigits(text, 10)) {
                return time(Long.parseLong(text) * 1000);
            }
            if (isEpochDigits(text, 13)) {
                return time(Long.parseLong(text));
            }
            String iso = text.indexOf(' ') > 0 ? text.replace(' ', 'T') : text;
            if (iso.endsWith("Z")) {
                return LocalDateTime.ofInstant(Instant.parse(text), ZoneId.systemDefault());
            }
            return LocalDateTime.parse(iso);
        } catch (Exception e) {
            return LocalDateTime.now();
        }
    }

    /** 判断是否为指定长度的纯数字串（epoch 秒/毫秒） */
    private static boolean isEpochDigits(String text, int length) {
        if (text.length() != length) {
            return false;
        }
        for (int i = 0; i < length; i++) {
            char c = text.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }
}
