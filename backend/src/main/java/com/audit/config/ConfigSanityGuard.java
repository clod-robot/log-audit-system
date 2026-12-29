package com.audit.config;

import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.env.Environment;
import org.springframework.scheduling.support.CronExpression;
import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * 启动期配置合理性校验（CFG-01，fail-fast）。
 *
 * <p>为未落在 {@code @ConfigurationProperties} 上的关键配置项（Netty Syslog 端口/线程、
 * 可信源 CIDR、定时任务 cron、进程角色、检索引擎等）提供统一校验；非法值立即阻止启动，
 * 并在异常信息中给出中文参数名与 yml 配置键，避免运行期才暴露。</p>
 *
 * <p>校验原则：</p>
 * <ul>
 *   <li>缺省（未配置）时使用与 application.yml 一致的默认值，dev/test 默认配置必须通过；</li>
 *   <li>可选列表类配置（如 allowed-sources）允许为空串（表示不限制，生产由 ProductionSecurityGuard 拦截）；</li>
 *   <li>一旦显式配置了非法值（端口越界、cron 不可解析、非法 CIDR、非法枚举等）绝不静默，直接失败。</li>
 * </ul>
 */
@Slf4j
@Component
public class ConfigSanityGuard {

    private static final Pattern IPV4 = Pattern.compile("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$");
    private static final Pattern IPV6_CHARS = Pattern.compile("^[0-9a-fA-F:.]+$");

    private final Environment environment;

    public ConfigSanityGuard(Environment environment) {
        this.environment = environment;
    }

    @PostConstruct
    public void validate() {
        List<String> errors = new ArrayList<>();
        validateRoleAndEngine(errors);
        validatePorts(errors);
        validateNettyAndNetflow(errors);
        validateCidrLists(errors);
        validateCronExpressions(errors);
        validateSearchAndIngest(errors);
        validateSecurityAndSse(errors);
        validateLifecycle(errors);
        validateThreatIntel(errors);
        validateUeba(errors);
        validateSoar(errors);
        validateDetectionAndSchedules(errors);
        validateMisc(errors);

        if (!errors.isEmpty()) {
            String message = "配置参数校验失败，系统拒绝启动：\n - " + String.join("\n - ", errors);
            log.error(message);
            throw new IllegalStateException(message);
        }
        log.info("配置参数启动校验通过");
    }

    // ================= 角色 / 检索引擎 =================

    private void validateRoleAndEngine(List<String> errors) {
        String roleRaw = raw("audit.role");
        if (roleRaw != null && roleRaw.isBlank()) {
            errors.add("进程角色（audit.role / AUDIT_ROLE）不能为空，仅支持: web / collector");
        } else {
            String role = roleRaw == null ? "web" : roleRaw.trim().toLowerCase(Locale.ROOT);
            if (!"web".equals(role) && !"collector".equals(role)) {
                errors.add("进程角色（audit.role / AUDIT_ROLE）仅支持 web / collector，当前值: " + roleRaw);
            }
        }

        String engineRaw = raw("audit.search.engine");
        if (engineRaw != null && engineRaw.isBlank()) {
            errors.add("检索引擎（audit.search.engine / AUDIT_SEARCH_ENGINE）不能为空，仅支持: mysql / elasticsearch");
        } else {
            String engine = engineRaw == null ? "mysql" : engineRaw.trim().toLowerCase(Locale.ROOT);
            if (!"mysql".equals(engine) && !"elasticsearch".equals(engine)) {
                errors.add("检索引擎（audit.search.engine / AUDIT_SEARCH_ENGINE）仅支持 mysql / elasticsearch，当前值: " + engineRaw);
            }
        }
    }

    // ================= 端口 =================

    private void validatePorts(List<String> errors) {
        intValue("server.port", "Web 服务端口", 8080, 1, 65535, errors);
        intValue("spring.data.redis.port", "Redis 端口", 6379, 1, 65535, errors);
        intValue("netty.syslog.udp-port", "Syslog UDP 监听端口", 5140, 1, 65535, errors);
        intValue("netty.syslog.tcp-port", "Syslog TCP 监听端口", 5141, 1, 65535, errors);
        intValue("netty.syslog.tls-port", "Syslog TLS 监听端口", 601, 1, 65535, errors);
        intValue("audit.netflow.udp-port", "NetFlow UDP 监听端口", 2055, 1, 65535, errors);
        intValue("audit.lifecycle.backup.port", "备份服务端口", 21, 1, 65535, errors);
    }

    // ================= Netty / NetFlow 线程与报文上限 =================

    private void validateNettyAndNetflow(List<String> errors) {
        intValue("netty.syslog.boss-threads", "Syslog Boss 线程数", 1, 1, 64, errors);
        intValue("netty.syslog.worker-threads", "Syslog Worker 线程数", 4, 1, 64, errors);
        intValue("netty.syslog.max-frame-length", "Syslog 单帧最大字节数", 65535, 1, 10 * 1024 * 1024, errors);
        intValue("netty.syslog.recv-buffer-bytes", "Syslog UDP 接收缓冲字节数", 2097152, 65536, 67108864, errors);
        intValue("netty.syslog.udp-receive-channels", "Syslog UDP 并行接收通道数", 1, 1, 16, errors);
        intValue("audit.netflow.max-packet-bytes", "NetFlow 单包最大字节数", 65535, 1, 65535, errors);
        intValue("audit.netflow.max-records-per-datagram", "NetFlow 单报文最大记录数", 1000, 1, 10000, errors);

        String syslogBind = stringValue("netty.syslog.bind-address", "0.0.0.0");
        if (!isIpLiteral(syslogBind)) {
            errors.add("Syslog 绑定地址（netty.syslog.bind-address / SYSLOG_BIND）必须为合法 IPv4/IPv6 字面量，当前值: " + syslogBind);
        }
        String netflowBind = stringValue("audit.netflow.bind-address", "0.0.0.0");
        if (!isIpLiteral(netflowBind)) {
            errors.add("NetFlow 绑定地址（audit.netflow.bind-address / AUDIT_NETFLOW_BIND）必须为合法 IPv4/IPv6 字面量，当前值: " + netflowBind);
        }
    }

    // ================= 可信源 / 代理白名单（CIDR 列表） =================

    private void validateCidrLists(List<String> errors) {
        validateCidrList("netty.syslog.allowed-sources", "Syslog 可信源白名单", raw("netty.syslog.allowed-sources"), errors);
        validateCidrList("audit.netflow.allowed-sources", "NetFlow 可信源白名单", raw("audit.netflow.allowed-sources"), errors);
        validateCidrList("audit.security.trusted-proxies", "可信反向代理白名单", raw("audit.security.trusted-proxies"), errors);
    }

    private void validateCidrList(String key, String label, String value, List<String> errors) {
        if (value == null || value.isBlank()) {
            // 空串表示不限制，由生产安全守卫在 prod 环境强制拦截
            return;
        }
        for (String part : value.split(",")) {
            String item = part.trim();
            if (item.isEmpty()) {
                continue;
            }
            String reason = validateCidrItem(item);
            if (reason != null) {
                errors.add(label + "（" + key + "）包含非法 IP/CIDR '" + item + "': " + reason);
            }
        }
    }

    /** 校验单个 IPv4/IPv6/CIDR；合法返回 null，非法返回中文原因 */
    static String validateCidrItem(String item) {
        if (item == null || item.isBlank()) {
            return "值为空";
        }
        String ip = item;
        int prefix = -1;
        int slash = item.indexOf('/');
        if (slash >= 0) {
            if (item.indexOf('/', slash + 1) >= 0) {
                return "CIDR 仅允许一个 '/'";
            }
            ip = item.substring(0, slash);
            String prefixText = item.substring(slash + 1);
            if (prefixText.isEmpty() || !prefixText.chars().allMatch(Character::isDigit)) {
                return "掩码长度必须为数字";
            }
            try {
                prefix = Integer.parseInt(prefixText);
            } catch (NumberFormatException e) {
                return "掩码长度非法";
            }
        }
        if (ip.isEmpty()) {
            return "IP 为空";
        }
        if (ip.indexOf(':') >= 0) {
            if (ip.length() > 45 || !IPV6_CHARS.matcher(ip).matches()) {
                return "IPv6 地址格式非法";
            }
            try {
                InetAddress.getByName(ip);
            } catch (Exception e) {
                return "IPv6 地址格式非法";
            }
            if (prefix >= 0 && prefix > 128) {
                return "IPv6 掩码长度必须在 0~128";
            }
            return null;
        }
        if (!IPV4.matcher(ip).matches()) {
            return "IPv4 地址格式非法";
        }
        for (String octet : ip.split("\\.")) {
            if (Integer.parseInt(octet) > 255) {
                return "IPv4 地址段超出 0~255";
            }
        }
        if (prefix >= 0 && prefix > 32) {
            return "IPv4 掩码长度必须在 0~32";
        }
        return null;
    }

    private static boolean isIpLiteral(String value) {
        if (value == null || value.isBlank() || value.indexOf('/') >= 0) {
            return false;
        }
        return validateCidrItem(value.trim()) == null;
    }

    // ================= Cron 表达式 =================

    private void validateCronExpressions(List<String> errors) {
        cronValue("audit.search.es-rollover-cron", "ES 索引滚动检查 cron", "0 5 1 * * ?", errors);
        cronValue("audit.search.es-cleanup-cron", "ES 索引兜底清理 cron", "0 35 1 * * ?", errors);
        cronValue("audit.ueba.train-cron", "UEBA 行为模型训练 cron", "0 20 2 * * ?", errors);
        cronValue("audit.lifecycle.archive-cron", "生命周期归档 cron", "0 30 2 * * ?", errors);
    }

    private void cronValue(String key, String label, String def, List<String> errors) {
        String raw = raw(key);
        String value = raw == null ? def : raw.trim();
        if (value.isEmpty()) {
            errors.add(label + "（" + key + "）不能为空");
            return;
        }
        try {
            CronExpression parsed = CronExpression.parse(value);
            if (parsed.next(LocalDateTime.now()) == null) {
                errors.add(label + "（" + key + "）cron 表达式没有未来执行时间: " + value);
            }
        } catch (IllegalArgumentException e) {
            errors.add(label + "（" + key + "）cron 表达式非法: " + value + "（" + e.getMessage() + "）");
        }
    }

    // ================= 检索 / 接入限流 =================

    private void validateSearchAndIngest(List<String> errors) {
        String scheme = stringValue("audit.search.es-scheme", "http");
        if (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme)) {
            errors.add("ES 协议（audit.search.es-scheme / AUDIT_ES_SCHEME）仅支持 http / https，当前值: " + scheme);
        }
        String analyzer = stringValue("audit.search.es-analyzer", "ngram");
        if (!"ngram".equalsIgnoreCase(analyzer) && !"ik_smart".equalsIgnoreCase(analyzer)
                && !"ik_max_word".equalsIgnoreCase(analyzer)) {
            errors.add("ES 分词器（audit.search.es-analyzer / AUDIT_ES_ANALYZER）仅支持 ngram / ik_smart / ik_max_word，当前值: " + analyzer);
        }
        String granularity = stringValue("audit.search.es-index-granularity", "week");
        if (!"week".equalsIgnoreCase(granularity) && !"month".equalsIgnoreCase(granularity)) {
            errors.add("ES 索引粒度（audit.search.es-index-granularity / AUDIT_ES_INDEX_GRANULARITY）仅支持 week / month，当前值: " + granularity);
        }

        intValue("audit.search.es-bulk-size", "ES 批量写入大小", 500, 1, 10000, errors);
        // OPT-C5：ES 写入调优参数
        intValue("audit.search.es-bulk-retries", "ES bulk 重试次数", 3, 0, 10, errors);
        intValue("audit.search.es-bulk-retry-backoff-ms", "ES bulk 重试退避毫秒", 200, 1, 60000, errors);
        intValue("audit.search.es-bulk-concurrency", "ES bulk 并发上限", 4, 1, 64, errors);
        intValue("audit.search.es-bulk-queue-wait-ms", "ES bulk 许可等待超时毫秒", 60000, 100, 600000, errors);
        // OPT-E1/E3：写索引 settings 与 bulk 字节上限
        intValue("audit.search.es-bulk-max-bytes", "ES bulk 单请求字节上限", 5 * 1024 * 1024, 1024, 104_857_600, errors);
        intValue("audit.search.es-merge-max-threads", "ES 单索引 merge 线程数", 1, 1, 16, errors);
        String esRefresh = stringValue("audit.search.es-refresh-interval", "10s").trim().toLowerCase();
        if (!Pattern.matches("^-1$|^\\d+(ms|s|m)$", esRefresh)) {
            errors.add("ES 刷新间隔（audit.search.es-refresh-interval / AUDIT_ES_REFRESH_INTERVAL）仅支持 -1 或 数字+ms/s/m，当前值: " + esRefresh);
        }
        String esDurability = stringValue("audit.search.es-translog-durability", "async").trim();
        if (!"request".equalsIgnoreCase(esDurability) && !"async".equalsIgnoreCase(esDurability)) {
            errors.add("ES translog 落盘策略（audit.search.es-translog-durability / AUDIT_ES_TRANSLOG_DURABILITY）仅支持 request / async，当前值: " + esDurability);
        }
        String esSync = stringValue("audit.search.es-translog-sync-interval", "5s").trim().toLowerCase();
        if (!Pattern.matches("^\\d+(ms|s)$", esSync)) {
            errors.add("ES translog 同步间隔（audit.search.es-translog-sync-interval / AUDIT_ES_TRANSLOG_SYNC_INTERVAL）仅支持 数字+ms/s，当前值: " + esSync);
        }
        intValue("audit.search.es-timeout-ms", "ES 超时毫秒", 5000, 100, 600000, errors);
        intValue("audit.search.es-shards", "ES 主分片数", 3, 1, 1024, errors);
        intValue("audit.search.es-replicas", "ES 副本数", 0, 0, 100, errors);
        intValue("audit.search.es-retention-days", "ES 日志保留天数", 365, 1, 36500, errors);
        intValue("audit.search.es-track-total-hits", "ES 总数统计上限", 10000, 1, 100_000_000, errors);
        intValue("audit.search.es-max-result-window", "ES 深分页窗口", 10000, 1, 1_000_000, errors);
        intValue("audit.search.es-slow-query-ms", "ES 慢查询阈值毫秒", 1000, 1, 600000, errors);
        intValue("audit.search.es-total-fields-limit", "ES 索引字段数上限", 200, 1, 10000, errors);
        String slowlogWarn = stringValue("audit.search.es-slowlog-query-warn", "2s");
        if (!Pattern.matches("^\\d+(ms|s|m|h|d)?$", slowlogWarn)) {
            errors.add("ES 慢日志阈值（audit.search.es-slowlog-query-warn / AUDIT_ES_SLOWLOG_QUERY_WARN）格式非法，应为数字+ms/s/m/h/d，当前值: " + slowlogWarn);
        }

        intValue("audit.search.pipe-max-length", "管道语句最大长度", 4000, 1, 1_000_000, errors);
        intValue("audit.search.pipe-max-stages", "管道最大段数", 8, 1, 100, errors);
        intValue("audit.search.pipe-max-rows", "管道最大扫描行数", 1000, 1, 1_000_000, errors);
        intValue("audit.search.pipe-max-range-days", "管道最大时间范围天数", 90, 1, 3650, errors);
        intValue("audit.search.schedule.poll-ms", "定时检索轮询间隔毫秒", 30000, 100, 3_600_000, errors);
        intValue("audit.search.schedule.cleanup-ms", "定时检索留痕清理间隔毫秒", 3600000, 1000, 86_400_000, errors);
        intValue("audit.search.schedule-run-retention-days", "定时检索执行留痕保留天数", 90, 0, 36500, errors);

        intValue("audit.ingest.rate-limit-per-minute", "接入限流每分钟请求数", 60, 0, 1_000_000, errors);
        intValue("audit.ingest.http.max-batch-records", "HTTP 单批最大条数", 2000, 1, 100000, errors);
        intValue("spring.kafka.consumer.max-poll-records", "Kafka 单次拉取最大条数", 1000, 1, 10000, errors);
        intValue("spring.kafka.listener.concurrency", "Kafka 批量消费并发度", 3, 1, 64, errors);
    }

    // ================= 安全 / 会话 / SSE =================

    private void validateSecurityAndSse(List<String> errors) {
        intValue("audit.security.idle-timeout-ms", "空闲会话超时毫秒", 1800000, 1000, 604_800_000, errors);
        intValue("audit.security.idle-sync-ms", "空闲活跃时间同步间隔毫秒", 10000, 0, 3_600_000, errors);
        intValue("audit.security.revoke-cache-ms", "令牌注销缓存毫秒", 2000, 0, 600_000, errors);
        longValue("audit.jwt.expiration-ms", "JWT 有效期毫秒", 86400000L, 60_000L, 2_592_000_000L, errors);
        intValue("audit.sse.max-clients", "SSE 最大连接数", 100, 1, 10000, errors);
        intValue("audit.sse.timeout-ms", "SSE 单连接超时毫秒", 600000, 1000, 86_400_000, errors);
    }

    // ================= 生命周期存储 =================

    private void validateLifecycle(List<String> errors) {
        intValue("audit.lifecycle.retention-days", "生命周期日志留存天数", 180, 1, 36500, errors);
        intValue("audit.lifecycle.gzip-level", "归档 GZIP 压缩级别", 6, 1, 9, errors);
        intValue("audit.lifecycle.batch-size", "归档单批读取条数", 5000, 1, 100000, errors);
        intValue("audit.lifecycle.parallel-chunks", "归档并行分片数", 4, 1, 64, errors);
        intValue("audit.lifecycle.max-archive-days-per-run", "单次调度最多补归档天数", 7, 1, 365, errors);
        intValue("audit.lifecycle.backup.timeout-ms", "备份超时毫秒", 30000, 100, 600000, errors);
        String backupType = stringValue("audit.lifecycle.backup.type", "local");
        if (!"local".equalsIgnoreCase(backupType) && !"ftp".equalsIgnoreCase(backupType)
                && !"nfs".equalsIgnoreCase(backupType)) {
            errors.add("备份类型（audit.lifecycle.backup.type / AUDIT_BACKUP_TYPE）仅支持 local / ftp / nfs，当前值: " + backupType);
        }
        Integer warn = intValue("audit.lifecycle.capacity.warn-percent", "容量告警阈值百分比", 80, 1, 100, errors);
        Integer critical = intValue("audit.lifecycle.capacity.critical-percent", "容量严重阈值百分比", 90, 1, 100, errors);
        if (warn != null && critical != null && warn >= critical) {
            errors.add("容量阈值配置非法（audit.lifecycle.capacity.*）：warn-percent(" + warn + ") 必须小于 critical-percent(" + critical + ")");
        }
        String compression = stringValue("audit.storage.compression", "dictionary");
        if (!"differential".equalsIgnoreCase(compression) && !"dictionary".equalsIgnoreCase(compression)
                && !"columnar".equalsIgnoreCase(compression)) {
            errors.add("存储压缩策略（audit.storage.compression）仅支持 differential / dictionary / columnar，当前值: " + compression);
        }
    }

    // ================= 威胁情报 =================

    private void validateThreatIntel(List<String> errors) {
        intValue("audit.threat-intel.min-confidence", "情报命中最低置信度", 70, 0, 100, errors);
        intValue("audit.threat-intel.min-risk-score", "情报命中最低风险分", 60, 0, 100, errors);
        intValue("audit.threat-intel.dedup-window-seconds", "情报命中去重窗口秒", 300, 0, 86400, errors);
        intValue("audit.threat-intel.cache-refresh-seconds", "情报缓存刷新间隔秒", 60, 1, 86400, errors);
        intValue("audit.threat-intel.pull-timeout-ms", "情报拉取超时毫秒", 30000, 100, 600000, errors);
        intValue("audit.threat-intel.hit-retention-days", "情报命中保留天数", 90, 0, 36500, errors);
        intValue("audit.threat-intel.retro-hunt-days", "情报回溯天数", 7, 1, 365, errors);
        intValue("audit.threat-intel.retro-hunt-max-iocs", "情报回溯单次最大 IOC 数", 20, 1, 10000, errors);
        intValue("audit.threat-intel.retro-hunt-sample-limit", "情报回溯单 IOC 样本上限", 50, 1, 10000, errors);

        String mispEnabled = stringValue("audit.threat-intel.misp-enabled", "false");
        String mispUrl = stringValue("audit.threat-intel.misp-url", "");
        if (Boolean.parseBoolean(mispEnabled) && mispUrl.isBlank()) {
            errors.add("启用 MISP 情报源时必须配置 audit.threat-intel.misp-url（AUDIT_TI_MISP_URL）");
        }
        String taxiiEnabled = stringValue("audit.threat-intel.taxii-enabled", "false");
        String taxiiUrl = stringValue("audit.threat-intel.taxii-url", "");
        if (Boolean.parseBoolean(taxiiEnabled) && taxiiUrl.isBlank()) {
            errors.add("启用 TAXII 情报源时必须配置 audit.threat-intel.taxii-url（AUDIT_TI_TAXII_URL）");
        }
        if (!mispUrl.isBlank() && !mispUrl.matches("^https?://.+")) {
            errors.add("MISP 地址（audit.threat-intel.misp-url / AUDIT_TI_MISP_URL）必须以 http:// 或 https:// 开头，当前值: " + mispUrl);
        }
        if (!taxiiUrl.isBlank() && !taxiiUrl.matches("^https?://.+")) {
            errors.add("TAXII 地址（audit.threat-intel.taxii-url / AUDIT_TI_TAXII_URL）必须以 http:// 或 https:// 开头，当前值: " + taxiiUrl);
        }
    }

    // ================= UEBA =================

    private void validateUeba(List<String> errors) {
        intValue("audit.ueba.risk-window-hours", "UEBA 风险计算时间窗小时", 24, 1, 8760, errors);
        doubleValue("audit.ueba.half-life-hours", "UEBA 时间衰减半衰期小时", 24.0, 0.1, 8760.0, errors);
        doubleValue("audit.ueba.propagation-factor", "UEBA 风险传播系数", 0.5, 0.0, 1.0, errors);
        doubleValue("audit.ueba.propagation-min-source-score", "UEBA 传播最小源分数", 25.0, 0.0, 1000.0, errors);
        doubleValue("audit.ueba.propagation-max-score", "UEBA 传播得分上限", 40.0, 0.0, 1000.0, errors);
        intValue("audit.ueba.propagation-max-targets", "UEBA 单源最大传播目标数", 10, 1, 1000, errors);
        intValue("audit.ueba.risk-max-signals", "UEBA 单类信号最大读取条数", 20000, 1, 10_000_000, errors);
        intValue("audit.ueba.train-lookback-days", "UEBA 训练窗口天数", 14, 1, 3650, errors);
        intValue("audit.ueba.cold-start-min-samples", "UEBA 冷启动最少样本量", 20, 1, 1_000_000, errors);
        intValue("audit.ueba.risk-refresh-seconds", "UEBA 风险快照重算间隔秒", 300, 1, 86400, errors);
    }

    // ================= SOAR =================

    private void validateSoar(List<String> errors) {
        intValue("audit.soar.max-depth", "SOAR 子流程最大嵌套深度", 3, 1, 10, errors);
        intValue("audit.soar.parallel-threads", "SOAR 并行分支线程数", 4, 1, 64, errors);
        intValue("audit.soar.approval-timeout-seconds", "SOAR 审批默认超时秒", 86400, 1, 2_592_000, errors);
        intValue("audit.soar.high-risk-required-approvals", "SOAR 高危动作审批人数", 1, 1, 2, errors);
        intValue("audit.soar.wait-max-seconds", "SOAR WAIT 节点最大等待秒", 3600, 1, 2_592_000, errors);
        intValue("audit.soar.reaper-interval-ms", "SOAR 恢复扫描间隔毫秒", 5000, 100, 3_600_000, errors);
        intValue("audit.soar.cleanup-interval-ms", "SOAR 清理扫描间隔毫秒", 3600000, 1000, 86_400_000, errors);
        intValue("audit.soar.cleanup-batch-size", "SOAR 单批清理条数", 500, 1, 2000, errors);
        intValue("audit.soar.approval-sla-reminder-minutes", "SOAR 审批 SLA 提前提醒分钟", 30, 0, 43200, errors);
        intValue("audit.soar.approval-sla-escalation-minutes", "SOAR 审批 SLA 超时升级分钟", 0, 0, 43200, errors);
        intValue("audit.soar.approval-sla-poll-ms", "SOAR 审批 SLA 扫描间隔毫秒", 60000, 1000, 3_600_000, errors);
    }

    // ================= 检测工程 / 定时任务 / 告警 =================

    private void validateDetectionAndSchedules(List<String> errors) {
        intValue("audit.detection.backtest.max-scan", "规则回测最大扫描条数", 200000, 1, 100_000_000, errors);
        intValue("audit.detection.backtest.batch-size", "规则回测每批扫描条数", 1000, 1, 100000, errors);
        intValue("audit.detection.backtest.max-range-days", "规则回测最大时间跨度天", 31, 1, 3650, errors);
        intValue("audit.alert.suppression-refresh-seconds", "告警抑制快照刷新间隔秒", 30, 1, 86400, errors);
        intValue("audit.incident.merge-window-minutes", "事件归并时间窗分钟", 60, 1, 43200, errors);
        intValue("audit.asset.risk-refresh-ms", "资产风险刷新间隔毫秒", 300000, 1000, 86_400_000, errors);
        intValue("audit.cluster.sweep-ms", "日志聚类扫描间隔毫秒", 60000, 1000, 86_400_000, errors);
    }

    // ================= 其他通用参数 =================

    private void validateMisc(List<String> errors) {
        intValue("audit.retention-days", "日志元数据留存天数", 180, 1, 36500, errors);
        intValue("audit.alert-dedup-window", "告警去重窗口秒", 300, 0, 86400, errors);
        intValue("audit.log-agg-window", "重复日志聚合窗口秒", 60, 0, 86400, errors);
        intValue("audit.log-agg-max-keys", "重复日志聚合指纹上限", 200000, 1, 10_000_000, errors);
        intValue("audit.collector.auto-register.max-entries", "Syslog 自动登记数据源总量上限", 5000, 1, 1_000_000, errors);
        intValue("audit.collector.auto-register.max-per-minute", "Syslog 自动登记每分钟配额", 60, 1, 100000, errors);

        intValue("audit.log.spool-recovery-batch-size", "日志 spool 回放批大小", 500, 1, 100000, errors);
        longValue("audit.log.spool-max-file-bytes", "日志 spool 单文件最大字节数", 64L * 1024 * 1024, 1L, 10L * 1024 * 1024 * 1024, errors);
        longValue("audit.log.spool-max-total-bytes", "日志 spool 总容量最大字节数", 512L * 1024 * 1024, 1L, 100L * 1024 * 1024 * 1024, errors);
        longValue("audit.log.stop-timeout-ms", "日志停机刷盘超时毫秒", 5000, 100, 600000, errors);
        intValue("audit.pool.alert.threads", "告警评估线程数（0=按CPU核数）", 0, 0, 256, errors);
        intValue("audit.pool.alert.queue-capacity", "告警评估队列容量", 10000, 100, 200000, errors);
        intValue("audit.log.flush-batch-size", "日志刷盘批量大小", 1000, 100, 10000, errors);
        intValue("audit.log.flush-interval-ms", "日志刷盘间隔毫秒", 100, 20, 5000, errors);
        intValue("audit.log.mysql-batch-size", "MySQL 批量插入分片大小", 1000, 100, 5000, errors);
        // OPT-K5：Kafka→MySQL 消费落库链路新增参数启动期校验
        intValue("audit.pool.consume-enrich.threads", "消费侧解析转换线程数（0=按CPU核数/2）", 0, 0, 64, errors);
        intValue("audit.pool.consume-enrich.queue-capacity", "消费侧解析转换队列容量", 4096, 128, 200000, errors);
        intValue("audit.pool.consume-detect.threads", "消费侧实时检测线程数（0=按CPU核数/2）", 0, 0, 64, errors);
        intValue("audit.pool.consume-detect.queue-capacity", "消费侧实时检测队列容量", 2048, 128, 200000, errors);
        intValue("audit.log.consume-enrich-chunk-size", "消费侧并行转换分片大小", 128, 1, 10000, errors);
        intValue("audit.log.consume-detect-batch-size", "消费侧检测合并组大小", 64, 1, 10000, errors);
    }

    // ================= 取值辅助 =================

    private String raw(String key) {
        return environment == null ? null : environment.getProperty(key);
    }

    private String stringValue(String key, String def) {
        String v = raw(key);
        return v == null ? def : v.trim();
    }

    private Integer intValue(String key, String label, int def, int min, int max, List<String> errors) {
        String raw = raw(key);
        if (raw == null) {
            return def;
        }
        if (raw.isBlank()) {
            errors.add(label + "（" + key + "）不能为空");
            return null;
        }
        try {
            int v = Integer.parseInt(raw.trim());
            if (v < min || v > max) {
                errors.add(label + "（" + key + "）必须在 " + min + "~" + max + " 之间，当前值: " + v);
                return null;
            }
            return v;
        } catch (NumberFormatException e) {
            errors.add(label + "（" + key + "）必须为整数，当前值: " + raw);
            return null;
        }
    }

    private Long longValue(String key, String label, long def, long min, long max, List<String> errors) {
        String raw = raw(key);
        if (raw == null) {
            return def;
        }
        if (raw.isBlank()) {
            errors.add(label + "（" + key + "）不能为空");
            return null;
        }
        try {
            long v = Long.parseLong(raw.trim());
            if (v < min || v > max) {
                errors.add(label + "（" + key + "）必须在 " + min + "~" + max + " 之间，当前值: " + v);
                return null;
            }
            return v;
        } catch (NumberFormatException e) {
            errors.add(label + "（" + key + "）必须为整数，当前值: " + raw);
            return null;
        }
    }

    private Double doubleValue(String key, String label, double def, double min, double max, List<String> errors) {
        String raw = raw(key);
        if (raw == null) {
            return def;
        }
        if (raw.isBlank()) {
            errors.add(label + "（" + key + "）不能为空");
            return null;
        }
        try {
            double v = Double.parseDouble(raw.trim());
            if (Double.isNaN(v) || Double.isInfinite(v) || v < min || v > max) {
                errors.add(label + "（" + key + "）必须在 " + min + "~" + max + " 之间，当前值: " + raw);
                return null;
            }
            return v;
        } catch (NumberFormatException e) {
            errors.add(label + "（" + key + "）必须为数字，当前值: " + raw);
            return null;
        }
    }
}
