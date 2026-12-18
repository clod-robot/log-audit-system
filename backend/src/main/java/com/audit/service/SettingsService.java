package com.audit.service;

import com.audit.collector.adapter.SyslogTlsServer;
import com.audit.collector.adapter.TcpSyslogServer;
import com.audit.collector.core.ReceiverPortResolver;
import com.audit.collector.model.CollectProtocol;
import com.audit.entity.SysConfig;
import com.audit.mapper.SysConfigMapper;
import com.audit.netty.NettySyslogServer;
import com.audit.normalizer.aggregate.LogAggregator;
import com.audit.rule.RuleEngine;
import com.audit.storage.lifecycle.LifecycleStorageProperties;
import jakarta.annotation.PostConstruct;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * 系统设置中心
 *
 * <p>职责：
 * <ul>
 *   <li>登记「可管理配置项」白名单（key / 类型 / 校验 / 是否需重启），拒绝任意键写入；</li>
 *   <li>聚合展示：DB 覆盖值 &gt; 环境变量/yml 当前值，并标注该键是否已有 DB 覆盖；</li>
 *   <li>保存：校验通过后 upsert sys_config，可热生效的键立即应用（如规则引擎开关）；</li>
 *   <li>NTP：读取 systemd-timesyncd 状态（timedatectl）、校验服务器地址后应用配置。</li>
 * </ul>
 * 安全约束：所有外部命令以参数数组执行（不走 shell），NTP 服务器经严格白名单校验。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SettingsService {

    private final SysConfigMapper configMapper;
    private final Environment env;
    private final RuleEngine ruleEngine;
    private final ReceiverPortResolver portResolver;
    private final NettySyslogServer udpSyslogServer;
    private final TcpSyslogServer tcpSyslogServer;
    private final SyslogTlsServer tlsSyslogServer;
    private final LifecycleStorageProperties lifecycleProperties;
    /** 运行时配置快照：DB 覆盖值统一入口，保证重启后仍以 DB 配置为准 */
    private final RuntimeSettings runtimeSettings;
    /** 重复日志聚合器：窗口参数支持热更新 */
    private final LogAggregator logAggregator;

    /** syslog 端口配置键 -> 协议码：保存时双写协议键，避免两个页面各写一份造成端口分歧 */
    private static final Map<String, String> SYSLOG_PORT_KEYS = Map.of(
            "netty.syslog.udp-port", "SYSLOG_UDP",
            "netty.syslog.tcp-port", "SYSLOG_TCP",
            "netty.syslog.tls-port", "SYSLOG_TLS");

    /**
     * 配置应用策略注册表（策略模式）：key -> 热更新动作。
     * 保存与启动同步共用同一套动作，杜绝「保存时生效、重启后失效」。
     */
    private final Map<String, Consumer<String>> appliers = new LinkedHashMap<>();
    /** 已下发的配置值，用于定时同步时做变更检测（避免每次轮询重复重绑端口） */
    private final Map<String, String> lastApplied = new ConcurrentHashMap<>();

    /** NTP 服务器地址白名单：域名或 IPv4（不含端口、协议、特殊字符，杜绝注入） */
    private static final Pattern NTP_SERVER = Pattern.compile("^[a-zA-Z0-9]([a-zA-Z0-9.\\-]{0,251}[a-zA-Z0-9])?$");
    private static final Pattern NUMBER = Pattern.compile("^\\d{1,6}$");
    private static final Pattern HOST = Pattern.compile("^[a-zA-Z0-9.\\-]{1,253}$|^\\d{1,3}(\\.\\d{1,3}){3}$");
    /** CIDR 列表：IPv4/IPv6/CIDR，逗号分隔；允许空串（表示不限制） */
    private static final Pattern CIDR_LIST = Pattern.compile(
            "^\\s*([0-9a-fA-F.:]{1,45}(/\\d{1,3})?)(\\s*,\\s*[0-9a-fA-F.:]{1,45}(/\\d{1,3})?)*\\s*$");

    /** NTP 配置专用键（存 DB，不属于 yml 配置） */
    public static final String NTP_SERVERS_KEY = "system.ntp.servers";
    public static final String NTP_FALLBACK_KEY = "system.ntp.fallback";
    private static final String NTP_SERVERS_DEFAULT = "ntp.aliyun.com ntp1.aliyun.com";
    private static final String NTP_FALLBACK_DEFAULT = "ntp.tencent.com time.windows.com";

    /** 可管理配置项登记表 */
    @Data
    public static class Def {
        final String key;
        final String label;
        final String category;
        /** number / bool / text */
        final String type;
        final boolean restartRequired;
        final Pattern pattern;
        final String description;
    }

    /** 两阶段保存中的待落库项（def 为 null 表示 NTP 专用键） */
    private record PendingSetting(String key, String value, Def def) {
    }

    private static final List<Def> DEFS = List.of(
            // ---------------- 基础 ----------------
            def("audit.retention-days", "日志留存天数(天)", "general", "number", false, NUMBER,
                    "结构化元数据留存天数，《网络安全法》要求不少于 180 天（保存后立即生效）"),
            def("audit.alert-dedup-window", "告警去重窗口(秒)", "general", "number", false, NUMBER,
                    "同一告警在该窗口内不重复触发（保存后立即生效）"),
            def("audit.rule-engine-enabled", "关联规则引擎", "general", "bool", false, null,
                    "关闭后停止评估新日志并产生告警（保存后立即生效）"),
            def("audit.api-docs-public", "API 文档匿名可见", "general", "bool", true, null,
                    "生产环境应为关闭"),
            // ---------------- 网络与接入 ----------------
            def("netty.syslog.udp-port", "Syslog UDP 端口", "network", "number", false, NUMBER,
                    "保存后引擎自动重绑监听端口、即时生效"),
            def("netty.syslog.tcp-port", "Syslog TCP 端口", "network", "number", false, NUMBER,
                    "保存后引擎自动重绑监听端口、即时生效"),
            def("netty.syslog.tls-port", "Syslog TLS 端口", "network", "number", false, NUMBER,
                    "保存后引擎自动重绑监听端口、即时生效"),
            def("netty.syslog.bind-address", "Syslog 绑定地址", "network", "text", false, HOST,
                    "保存后引擎自动重绑、即时生效；生产建议绑定内网 IP 而非 0.0.0.0"),
            def("netty.syslog.allowed-sources", "Syslog 可信源(CIDR)", "network", "text", false, CIDR_LIST,
                    "逗号分隔；为空不限制。保存后立即生效，生产必须配置白名单"),
            def("audit.cors.allowed-origins", "CORS 允许来源", "network", "text", true, null,
                    "逗号分隔，生产配置为真实前端域名"),
            def("audit.security.trusted-proxies", "可信反向代理", "network", "text", true, CIDR_LIST,
                    "只有来自这些地址的请求才采信 X-Forwarded-For"),
            // 2026-11-30 回退可信 IP 访问控制：按用户要求撤销 IP 白名单拦截，网络管理页保留并改为网卡管理/诊断工具
            // ---------------- 解析与聚合 ----------------
            def("audit.log-agg-window", "重复日志聚合窗口(秒)", "general", "number", false, NUMBER,
                    "同一窗口内结构相同的日志合并为一条并累计重复次数；0 表示关闭聚合（保存后立即生效）"),
            def("audit.log-agg-max-keys", "聚合指纹上限", "general", "number", false, NUMBER,
                    "聚合器最多跟踪的日志指纹数量，用于约束内存占用（保存后立即生效）")
    );

    private static Def def(String key, String label, String category, String type,
                           boolean restartRequired, Pattern pattern, String description) {
        return new Def(key, label, category, type, restartRequired, pattern, description);
    }

    // ================= 配置下发（策略注册 + 启动/定时同步） =================

    /**
     * 注册「配置键 -> 热更新动作」。
     *
     * <p>历史问题：热生效逻辑写死在保存流程里，重启后 DB 覆盖值不再下发，
     * 引擎回退到 yml；DB 直改也不会生效。统一注册后，保存与启动同步走同一套动作。</p>
     */
    @PostConstruct
    void initAppliers() {
        appliers.put("audit.rule-engine-enabled",
                value -> ruleEngine.setRuleEngineEnabled(Boolean.parseBoolean(value)));
        appliers.put("audit.alert-dedup-window",
                value -> ruleEngine.setAlertDedupWindow(parseInt(value, 300)));
        appliers.put("audit.retention-days",
                value -> lifecycleProperties.setRetentionDays(parseInt(value, 180)));
        appliers.put("audit.log-agg-window",
                value -> logAggregator.setWindowSeconds(parseInt(value, 3600)));
        appliers.put("audit.log-agg-max-keys",
                value -> logAggregator.setMaxKeys(parseInt(value, 200000)));
        // Syslog 监听参数：任一变化都触发一次重绑；重绑内部对未变化的端口/白名单做 no-op
        Consumer<String> syslog = value -> rebindSyslogReceivers();
        appliers.put("netty.syslog.udp-port", syslog);
        appliers.put("netty.syslog.tcp-port", syslog);
        appliers.put("netty.syslog.tls-port", syslog);
        appliers.put("netty.syslog.bind-address", syslog);
        appliers.put("netty.syslog.allowed-sources", syslog);
    }

    /** 一次性重绑三个 Syslog 接收器（端口/绑定地址/可信源以 sys_config 当前值为准） */
    private void rebindSyslogReceivers() {
        udpSyslogServer.rebind(portResolver.resolvePort(CollectProtocol.SYSLOG_UDP, 5140, "netty.syslog.udp-port"));
        tcpSyslogServer.rebind(portResolver.resolvePort(CollectProtocol.SYSLOG_TCP, 5141, "netty.syslog.tcp-port"));
        tlsSyslogServer.rebind(portResolver.resolvePort(CollectProtocol.SYSLOG_TLS, 601, "netty.syslog.tls-port"));
    }

    /**
     * 把 DB 覆盖值同步到引擎。启动完成后执行一次（applyAll=true），
     * 之后由 {@link SettingsBootstrap} 定时调用（只下发发生变化的键）。
     *
     * @return 本次实际下发的键数量
     */
    public synchronized int syncFromDb(boolean applyAll) {
        runtimeSettings.refresh();
        Map<String, String> overrides = runtimeSettings.rawOverrides();
        int applied = 0;
        for (String key : appliers.keySet()) {
            String value = overrides.get(key);
            if (value == null) {
                // DB 行被删除：回退到 yml 值，避免引擎长期停留在旧配置
                if (lastApplied.remove(key) != null) {
                    String fallback = env.getProperty(key);
                    if (fallback != null && apply(key, fallback)) {
                        applied++;
                    }
                }
                continue;
            }
            if (!applyAll && value.equals(lastApplied.get(key))) {
                continue;
            }
            if (apply(key, value)) {
                lastApplied.put(key, value);
                applied++;
            }
        }
        if (applied > 0) {
            log.info("系统配置已下发引擎: {} 项", applied);
        }
        return applied;
    }

    /** 执行单个配置的热更新动作，异常只告警不影响其它配置 */
    private boolean apply(String key, String value) {
        Consumer<String> applier = appliers.get(key);
        if (applier == null) {
            return false;
        }
        try {
            applier.accept(value);
            return true;
        } catch (Exception e) {
            log.warn("配置[{}]热更新失败，保持原值: {}", key, e.getMessage());
            return false;
        }
    }

    private static int parseInt(String value, int fallback) {
        try {
            return Integer.parseInt(value.trim());
        } catch (Exception e) {
            return fallback;
        }
    }

    // ================= 查询 =================

    /** 全量设置视图：配置项 + 系统信息 + NTP */
    public Map<String, Object> all() {
        Map<String, String> overrides = loadOverrides();
        List<Map<String, Object>> items = new ArrayList<>();
        for (Def d : DEFS) {
            String dbValue = overrides.get(d.key);
            String value = dbValue != null ? dbValue : current(d.key);
            items.add(Map.of(
                    "key", d.key,
                    "label", d.label,
                    "category", d.category,
                    "type", d.type,
                    "value", value,
                    "restartRequired", d.restartRequired,
                    "description", d.description,
                    "modified", dbValue != null
            ));
        }
        return Map.of(
                "items", items,
                "system", systemInfo(),
                "ntp", ntpSettings()
        );
    }

    private Map<String, String> loadOverrides() {
        return configMapper.selectAll().stream()
                .collect(Collectors.toMap(SysConfig::getConfigKey, SysConfig::getConfigValue, (a, b) -> a));
    }

    /** 当前生效值：环境变量/yml 的实际取值 */
    private String current(String key) {
        String v = env.getProperty(key);
        return v == null ? "" : v;
    }

    private Map<String, Object> systemInfo() {
        Runtime rt = Runtime.getRuntime();
        return Map.of(
                "javaVersion", System.getProperty("java.version"),
                "osName", System.getProperty("os.name") + " " + System.getProperty("os.version"),
                "osArch", System.getProperty("os.arch"),
                "timezone", java.util.TimeZone.getDefault().getID(),
                "now", LocalDateTime.now().toString(),
                "jvmMaxMemoryMb", rt.maxMemory() / 1024 / 1024,
                "jvmUsedMemoryMb", (rt.totalMemory() - rt.freeMemory()) / 1024 / 1024
        );
    }

    /** NTP 配置与实时同步状态 */
    public Map<String, Object> ntpSettings() {
        Map<String, String> overrides = loadOverrides();
        String servers = overrides.getOrDefault(NTP_SERVERS_KEY, NTP_SERVERS_DEFAULT);
        String fallback = overrides.getOrDefault(NTP_FALLBACK_KEY, NTP_FALLBACK_DEFAULT);
        Map<String, Object> status = ntpStatus();
        return Map.of("servers", servers, "fallback", fallback, "status", status);
    }

    /**
     * 读取 systemd-timesyncd 同步状态。
     * 通过 timedatectl 查询（仅读操作）；不可用时返回 available=false，前端降级展示。
     */
    public Map<String, Object> ntpStatus() {
        ProcResult r = run(List.of("timedatectl", "show"), 4000);
        Map<String, Object> m = new java.util.LinkedHashMap<>();
        if (r.code != 0) {
            m.put("available", false);
            m.put("reason", "无法读取系统时间服务状态（timedatectl 不可用或无权限）");
            return m;
        }
        Map<String, String> kv = new java.util.HashMap<>();
        for (String line : r.output.split("\n")) {
            int i = line.indexOf('=');
            if (i > 0) kv.put(line.substring(0, i), line.substring(i + 1));
        }
        m.put("available", true);
        m.put("ntpEnabled", "yes".equalsIgnoreCase(kv.getOrDefault("NTP", "no")));
        m.put("synchronized", "yes".equalsIgnoreCase(kv.getOrDefault("NTPSynchronized", "no")));
        m.put("timezone", kv.getOrDefault("Timezone", java.util.TimeZone.getDefault().getID()));
        return m;
    }

    // ================= 保存 =================

    /**
     * 批量保存。body 形如 {"items": {"audit.retention-days": "365", ...}}
     *
     * @return 更新数量与需要重启才能生效的键
     */
    public Map<String, Object> save(Map<String, Object> body, String operator) {
        @SuppressWarnings("unchecked")
        Map<String, Object> items = (Map<String, Object>) body.getOrDefault("items", Map.of());
        if (items.isEmpty()) {
            throw new IllegalArgumentException("没有需要保存的配置项");
        }
        // 两阶段提交：先整体校验，再统一落库。
        // 原实现边校验边写入，若后面的键非法会抛错，但前面的键已经写入 DB 并下发，
        // 前端提示「保存失败」却残留部分新配置，造成热更新后状态与预期不一致。
        List<String> restartKeys = new ArrayList<>();
        List<PendingSetting> pending = new ArrayList<>(items.size());
        for (Map.Entry<String, Object> e : items.entrySet()) {
            String key = e.getKey();
            String value = e.getValue() == null ? "" : String.valueOf(e.getValue()).trim();
            // NTP 专用键：只存 DB，随「应用」动作写入操作系统
            if (NTP_SERVERS_KEY.equals(key) || NTP_FALLBACK_KEY.equals(key)) {
                validateNtpServers(value);
                pending.add(new PendingSetting(key, value, null));
                continue;
            }
            Def d = DEFS.stream().filter(x -> x.key.equals(key)).findFirst()
                    .orElseThrow(() -> new IllegalArgumentException("非法配置项: " + key));
            validate(d, value);
            pending.add(new PendingSetting(key, value, d));
            if (d.restartRequired) {
                restartKeys.add(key);
            }
        }
        int updated = 0;
        for (PendingSetting p : pending) {
            String key = p.key();
            String value = p.value();
            if (p.def() == null) {
                upsert(key, value, "ntp",
                        NTP_SERVERS_KEY.equals(key) ? "NTP 服务器（空格分隔）" : "NTP 备用服务器", operator);
            } else {
                upsert(key, value, p.def().category, p.def().label, operator);
                // Syslog 端口：双写协议键，保证「设置中心」与「接入协议」两个页面读到的端口一致
                String protocolCode = SYSLOG_PORT_KEYS.get(key);
                if (protocolCode != null) {
                    upsert("collect.protocol." + protocolCode + ".port", value, "network",
                            "接入协议 " + protocolCode + " 端口", operator);
                }
            }
            updated++;
        }
        // Syslog 监听端口/绑定地址/可信源白名单：保存后触发三个接收器动态重绑（重绑时一并刷新白名单与地址）
        boolean syslogTouched = items.containsKey("netty.syslog.udp-port")
                || items.containsKey("netty.syslog.tcp-port")
                || items.containsKey("netty.syslog.tls-port")
                || items.containsKey("netty.syslog.bind-address")
                || items.containsKey("netty.syslog.allowed-sources");
        java.util.Map<String, Boolean> syslogApplied = new java.util.LinkedHashMap<>();
        // 与 SettingsBootstrap 的周期同步共用同一把锁，避免「保存下发」与「定时差异下发」交错，
        // 出现先应用新值、随后被旧快照覆盖的抖动。
        synchronized (this) {
            // 统一热下发：走策略注册表，新增配置项只需注册 applier，避免遗漏
            runtimeSettings.refresh();
            Map<String, String> latest = runtimeSettings.rawOverrides();
            for (Map.Entry<String, Object> e : items.entrySet()) {
                String key = e.getKey();
                if (!appliers.containsKey(key) || key.startsWith("netty.syslog.")) {
                    continue; // Syslog 由下方统一重绑，避免同一批保存触发多次
                }
                String value = latest.get(key);
                if (value != null && apply(key, value)) {
                    lastApplied.put(key, value);
                }
            }
            if (syslogTouched) {
                syslogApplied.put("udp", udpSyslogServer.rebind(
                        portResolver.resolvePort(CollectProtocol.SYSLOG_UDP, 5140, "netty.syslog.udp-port")));
                syslogApplied.put("tcp", tcpSyslogServer.rebind(
                        portResolver.resolvePort(CollectProtocol.SYSLOG_TCP, 5141, "netty.syslog.tcp-port")));
                syslogApplied.put("tls", tlsSyslogServer.rebind(
                        portResolver.resolvePort(CollectProtocol.SYSLOG_TLS, 601, "netty.syslog.tls-port")));
                // 记录已下发值，定时同步不再重复处理
                latest.forEach((k, v) -> {
                    if (k.startsWith("netty.syslog.")) {
                        lastApplied.put(k, v);
                    }
                });
                log.info("Syslog 接收器已按新配置重绑: {}", syslogApplied);
            }
        }
        log.info("系统设置已保存: {} 项, 操作人: {}, 需重启键: {}", updated, operator, restartKeys);
        Map<String, Object> out = new java.util.LinkedHashMap<>();
        out.put("updated", updated);
        out.put("restartRequiredKeys", restartKeys);
        if (syslogTouched) {
            out.put("syslogRebound", syslogApplied);
        }
        return out;
    }

    private void validate(Def d, String value) {
        if ("number".equals(d.type) && !NUMBER.matcher(value).matches()) {
            throw new IllegalArgumentException(d.label + " 必须为正整数: " + value);
        }
        if ("bool".equals(d.type) && !("true".equalsIgnoreCase(value) || "false".equalsIgnoreCase(value))) {
            throw new IllegalArgumentException(d.label + " 必须为 true/false");
        }
        if ("text".equals(d.type) && d.pattern != null && !d.pattern.matcher(value).matches()) {
            throw new IllegalArgumentException(d.label + " 格式不合法: " + value);
        }
        if (value.length() > 512) {
            throw new IllegalArgumentException(d.label + " 长度超限");
        }
    }

    private void upsert(String key, String value, String category, String description, String operator) {
        SysConfig row = configMapper.selectByKey(key);
        if (row == null) {
            row = new SysConfig();
            row.setConfigKey(key);
            row.setConfigValue(value);
            row.setCategory(category);
            row.setDescription(description);
            row.setUpdateBy(operator);
            row.setUpdateTime(LocalDateTime.now());
            configMapper.insert(row);
        } else {
            row.setConfigValue(value);
            row.setCategory(category);
            row.setUpdateBy(operator);
            row.setUpdateTime(LocalDateTime.now());
            configMapper.updateById(row);
        }
    }

    // ================= NTP 应用 =================

    /**
     * 将 NTP 配置写入 /etc/systemd/timesyncd.conf 并重启时间同步服务。
     * 所有命令以参数数组执行、NTP 服务器严格白名单校验，杜绝注入。
     */
    public Map<String, Object> applyNtp(Map<String, Object> body) {
        String servers = String.valueOf(body.getOrDefault("servers", NTP_SERVERS_DEFAULT)).trim();
        String fallback = String.valueOf(body.getOrDefault("fallback", NTP_FALLBACK_DEFAULT)).trim();
        validateNtpServers(servers);
        if (!fallback.isEmpty()) validateNtpServers(fallback);
        // 先持久化到 sys_config，再应用到操作系统
        upsert(NTP_SERVERS_KEY, servers, "ntp", "NTP 服务器（空格分隔）", "admin");
        upsert(NTP_FALLBACK_KEY, fallback, "ntp", "NTP 备用服务器", "admin");

        List<String> steps = new ArrayList<>();
        Path tmp = null;
        try {
            String conf = "[Time]\nNTP=" + servers.replace(',', ' ').replaceAll("\\s+", " ")
                    + "\nFallbackNTP=" + fallback.replace(',', ' ').replaceAll("\\s+", " ") + "\n";
            tmp = Files.createTempFile("timesyncd-", ".conf");
            Files.writeString(tmp, conf, StandardCharsets.UTF_8);
            // 备份原配置（幂等：仅在无备份时生成）
            ProcResult exists = run(List.of("sudo", "test", "-f", "/etc/systemd/timesyncd.conf"), 3000);
            if (exists.code == 0) {
                ProcResult backed = run(List.of("sudo", "test", "-e", "/etc/systemd/timesyncd.conf.bak.settings"), 3000);
                if (backed.code != 0) {
                    ProcResult cp = run(List.of("sudo", "cp", "-p", "/etc/systemd/timesyncd.conf",
                            "/etc/systemd/timesyncd.conf.bak.settings"), 5000);
                    if (cp.code != 0) log.warn("备份 timesyncd 配置失败: {}", cp.output);
                }
            }
            ProcResult w = run(List.of("sudo", "cp", tmp.toString(), "/etc/systemd/timesyncd.conf"), 5000);
            steps.add("写入 /etc/systemd/timesyncd.conf: " + (w.code == 0 ? "OK" : "失败 " + w.output));
            if (w.code != 0) return fail(steps);
            ProcResult rs = run(List.of("sudo", "systemctl", "restart", "systemd-timesyncd"), 10000);
            steps.add("重启 systemd-timesyncd: " + (rs.code == 0 ? "OK" : "失败 " + rs.output));
            if (rs.code != 0) return fail(steps);
            run(List.of("sudo", "timedatectl", "set-ntp", "true"), 5000);
            steps.add("开启 NTP 同步(timedatectl set-ntp true): OK");
            return Map.of("applied", true, "steps", steps, "servers", servers, "fallback", fallback);
        } catch (Exception e) {
            log.warn("NTP 应用失败", e);
            steps.add("异常: " + e.getMessage());
            return fail(steps);
        } finally {
            if (tmp != null) {
                try { Files.deleteIfExists(tmp); } catch (IOException ignore) { }
            }
        }
    }

    private Map<String, Object> fail(List<String> steps) {
        steps.add("手动命令(服务器上以 root 执行): ");
        steps.add("  sudo tee /etc/systemd/timesyncd.conf <<'EOF'\n[Time]\nNTP=<服务器列表>\nFallbackNTP=<备用>\nEOF\n  sudo systemctl restart systemd-timesyncd");
        return Map.of("applied", false, "steps", steps);
    }

    private void validateNtpServers(String servers) {
        for (String s : servers.split("[\\s,]+")) {
            if (s.isEmpty()) continue;
            if (!NTP_SERVER.matcher(s).matches()) {
                throw new IllegalArgumentException("NTP 服务器格式不合法: " + s);
            }
        }
    }

    // ================= 进程执行 =================

    @Data
    static class ProcResult {
        final int code;
        final String output;
    }

    private ProcResult run(List<String> cmd, long timeoutMs) {
        try {
            Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
            // 修复：先限时等待进程退出，超时立即强杀；再读取输出。
            // 原实现先无超时 readAllBytes()——子进程卡住不关闭 stdout 时会永久阻塞，
            // waitFor 的超时永远执行不到，调用线程被挂死。
            boolean done = p.waitFor(timeoutMs, TimeUnit.MILLISECONDS);
            if (!done) {
                p.destroyForcibly();
                p.waitFor(2, TimeUnit.SECONDS);
                return new ProcResult(-1, "timeout after " + timeoutMs + "ms");
            }
            byte[] out;
            try (var in = p.getInputStream()) {
                out = in.readAllBytes();
            }
            return new ProcResult(p.exitValue(), new String(out, StandardCharsets.UTF_8).trim());
        } catch (Exception e) {
            return new ProcResult(-1, e.getMessage() == null ? e.toString() : e.getMessage());
        }
    }
}
