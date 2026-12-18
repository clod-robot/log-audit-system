package com.audit.collector.controller;

import com.audit.collector.adapter.SyslogTlsServer;
import com.audit.collector.adapter.TcpSyslogServer;
import com.audit.collector.catalog.DeviceProfileCatalog;
import com.audit.collector.core.DatasourceLifecycleManager;
import com.audit.collector.core.ReceiverPortResolver;
import com.audit.collector.core.SyslogAutoRegistrationService;
import com.audit.collector.entity.CollectDatasource;
import com.audit.collector.mapper.CollectDatasourceMapper;
import com.audit.collector.model.CollectProtocol;
import com.audit.collector.spi.AdapterRegistry;
import com.audit.common.PageResult;
import com.audit.entity.SysConfig;
import com.audit.mapper.SysConfigMapper;
import com.audit.common.Result;
import com.audit.netty.NettySyslogServer;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.core.env.Environment;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import org.springframework.beans.factory.ObjectProvider;

import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 采集数据源管理：多协议数据源 CRUD、启停、令牌轮换、协议与品牌库元数据。
 */
@Tag(name = "采集数据源", description = "多源异构采集数据源管理")
@RestController
@RequestMapping("/collect/datasources")
@RequiredArgsConstructor
public class CollectDatasourceController {

    private static final long MAX_PAGE_SIZE = 200;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final ObjectMapper MAPPER = new ObjectMapper();
    /** 需要在 configJson 中脱敏的敏感键（小写匹配） */
    private static final java.util.Set<String> SECRET_KEYS = java.util.Set.of(
            "password", "passwd", "pwd", "secret", "token", "accesskey", "secretkey",
            "accesskeyid", "accesskeysecret", "privatekey", "apikey", "apisecret", "clientsecret");

    /** 结构感知脱敏：解析 configJson，递归将敏感键的值替换为 ******；非 JSON 则整体打码 */
    private static String maskConfig(String configJson) {
        if (configJson == null || configJson.isBlank()) return configJson;
        try {
            JsonNode root = MAPPER.readTree(configJson);
            maskNode(root);
            return MAPPER.writeValueAsString(root);
        } catch (Exception e) {
            return "******";
        }
    }

    private static void maskNode(JsonNode node) {
        if (node instanceof ObjectNode obj) {
            java.util.Iterator<java.util.Map.Entry<String, JsonNode>> it = obj.fields();
            while (it.hasNext()) {
                java.util.Map.Entry<String, JsonNode> e = it.next();
                JsonNode v = e.getValue();
                if (v.isObject() || v.isArray()) {
                    maskNode(v);
                } else if (SECRET_KEYS.contains(e.getKey().toLowerCase(java.util.Locale.ROOT))) {
                    obj.put(e.getKey(), "******");
                }
            }
        } else if (node.isArray()) {
            node.forEach(CollectDatasourceController::maskNode);
        }
    }

    private final CollectDatasourceMapper datasourceMapper;
    private final DatasourceLifecycleManager lifecycleManager;
    private final AdapterRegistry adapterRegistry;
    private final DeviceProfileCatalog deviceCatalog;
    private final SysConfigMapper configMapper;
    private final SyslogAutoRegistrationService syslogAutoRegistration;
    private final ReceiverPortResolver portResolver;
    private final NettySyslogServer udpSyslogServer;
    private final TcpSyslogServer tcpSyslogServer;
    private final SyslogTlsServer tlsSyslogServer;
    private final Environment env;
    /** 数据源写操作后立即失效 HTTP 接入令牌缓存（避免循环依赖用 ObjectProvider 延迟取） */
    private final ObjectProvider<HttpIngestController> ingestController;

    private void invalidateIngestCache() {
        HttpIngestController controller = ingestController.getIfAvailable();
        if (controller != null) controller.invalidateCache();
    }

    @Operation(summary = "分页查询数据源")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','SYS_ADMIN')")
    @GetMapping("/page")
    public Result<PageResult<CollectDatasource>> page(@RequestParam(defaultValue = "1") long page,
                                                      @RequestParam(defaultValue = "20") long size,
                                                      @RequestParam(required = false) String keyword,
                                                      @RequestParam(required = false) String protocol,
                                                      @RequestParam(required = false) Integer enabled) {
        long safePage = Math.max(1, page);
        long safeSize = Math.max(1, Math.min(size, MAX_PAGE_SIZE));
        long offset = Math.max(0, (safePage - 1) * safeSize);
        String kw = keyword == null || keyword.isBlank() ? null
                : (keyword.length() > 100 ? keyword.substring(0, 100) : keyword);
        String proto = protocol == null || protocol.isBlank() ? null : protocol;
        long total = datasourceMapper.countSearch(kw, proto, enabled);
        List<CollectDatasource> records = total == 0
                ? List.of()
                : datasourceMapper.searchPage(kw, proto, enabled, offset, safeSize);
        records.forEach(ds -> {
            ds.setAccessTokenHash(ds.getAccessTokenHash() == null ? null : "******");
            ds.setConfigJson(maskConfig(ds.getConfigJson()));
        });
        return Result.ok(PageResult.of(records, total, safePage, safeSize));
    }

    @Operation(summary = "数据源详情")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','SYS_ADMIN')")
    @GetMapping("/{id}")
    public Result<CollectDatasource> detail(@PathVariable Long id) {
        CollectDatasource ds = datasourceMapper.selectById(id);
        if (ds == null) {
            return Result.fail(404, "数据源不存在");
        }
        ds.setAccessTokenHash(ds.getAccessTokenHash() == null ? null : "******");
        ds.setConfigJson(maskConfig(ds.getConfigJson()));
        return Result.ok(ds);
    }

    @Operation(summary = "保存数据源")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','SYS_ADMIN')")
    @PostMapping("/save")
    public Result<CollectDatasource> save(@RequestBody CollectDatasource ds) {
        String error = validate(ds);
        if (error != null) {
            return Result.fail(400, error);
        }
        if (ds.getId() == null) {
            ds.setEnabled(ds.getEnabled() == null ? 1 : ds.getEnabled());
            ds.setHealthStatus(1);
            ds.setCollectedCount(0L);
            ds.setErrorCount(0L);
            datasourceMapper.insert(ds);
        } else {
            CollectDatasource existing = datasourceMapper.selectById(ds.getId());
            if (existing == null) {
                return Result.fail(404, "数据源不存在");
            }
            // 令牌与累计统计不允许通过编辑接口覆盖
            ds.setAccessTokenHash(existing.getAccessTokenHash());
            ds.setCollectedCount(null);
            ds.setErrorCount(null);
            datasourceMapper.updateById(ds);
        }
        CollectDatasource saved = datasourceMapper.selectById(ds.getId());
        if (saved.getEnabled() != null && saved.getEnabled() == 1) {
            lifecycleManager.startOne(saved);
        } else {
            lifecycleManager.stopOne(saved.getId());
        }
        invalidateIngestCache();
        return Result.ok(saved);
    }

    @Operation(summary = "删除数据源")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @DeleteMapping("/{id}")
    public Result<Void> delete(@PathVariable Long id) {
        CollectDatasource ds = datasourceMapper.selectById(id);
        lifecycleManager.stopOne(id);
        datasourceMapper.deleteById(id);
        // 清除 Syslog 自动登记缓存，避免同一设备再次上报时命中已删记录
        if (ds != null && ds.getProtocol() != null && ds.getHost() != null) {
            syslogAutoRegistration.evict(ds.getProtocol(), ds.getHost());
        }
        invalidateIngestCache();
        return Result.ok();
    }

    @Operation(summary = "立即启动采集通道")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','SYS_ADMIN')")
    @PostMapping("/{id}/start")
    public Result<Map<String, Object>> start(@PathVariable Long id) {
        CollectDatasource ds = datasourceMapper.selectById(id);
        if (ds == null) {
            return Result.fail(404, "数据源不存在");
        }
        boolean ok = lifecycleManager.startOne(ds);
        invalidateIngestCache();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("started", ok);
        m.put("protocol", ds.getProtocol());
        return ok ? Result.ok(m) : Result.fail(500, "启动失败，请检查协议适配器与配置");
    }

    @Operation(summary = "停止采集通道")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','SYS_ADMIN')")
    @PostMapping("/{id}/stop")
    public Result<Void> stop(@PathVariable Long id) {
        lifecycleManager.stopOne(id);
        invalidateIngestCache();
        return Result.ok();
    }

    @Operation(summary = "重新加载全部采集通道")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','SYS_ADMIN')")
    @PostMapping("/reload")
    public Result<Map<String, Object>> reload() {
        int started = lifecycleManager.reloadAll();
        // 同时按 sys_config 当前配置重绑 Syslog 三个监听端口（与接入协议页保持一致）
        boolean udpOk = udpSyslogServer.rebind(portResolver.resolvePort(CollectProtocol.SYSLOG_UDP,
                5140, "netty.syslog.udp-port"));
        boolean tcpOk = tcpSyslogServer.rebind(portResolver.resolvePort(CollectProtocol.SYSLOG_TCP,
                5141, "netty.syslog.tcp-port"));
        boolean tlsOk = tlsSyslogServer.rebind(portResolver.resolvePort(CollectProtocol.SYSLOG_TLS,
                601, "netty.syslog.tls-port"));
        return Result.ok(Map.of("started", started,
                "syslogUdpRebound", udpOk, "syslogTcpRebound", tcpOk, "syslogTlsRebound", tlsOk));
    }

    @Operation(summary = "轮换被动接入令牌（HTTP/Agent），明文仅返回一次")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @PostMapping("/{id}/token")
    public Result<Map<String, String>> rotateToken(@PathVariable Long id) {
        CollectDatasource ds = datasourceMapper.selectById(id);
        if (ds == null) {
            return Result.fail(404, "数据源不存在");
        }
        CollectProtocol p = CollectProtocol.of(ds.getProtocol());
        if (p != CollectProtocol.HTTP && p != CollectProtocol.AGENT) {
            return Result.fail(400, "仅 HTTP/Agent 协议需要接入令牌");
        }
        String token = newToken();
        CollectDatasource update = new CollectDatasource();
        update.setId(id);
        update.setAccessTokenHash(sha256(token));
        datasourceMapper.updateById(update);
        invalidateIngestCache();
        return Result.ok(Map.of("token", token));
    }

    /** 协议端口覆盖值：Syslog 以设置中心键为准，其余读协议键，无则用枚举默认值 */
    private java.util.Map<String, Integer> protocolPortOverrides() {
        java.util.Map<String, Integer> out = new java.util.LinkedHashMap<>();
        try {
            java.util.Map<String, String> kv = new java.util.HashMap<>();
            for (SysConfig c : configMapper.selectAll()) {
                if (c.getConfigKey() != null && c.getConfigValue() != null) {
                    kv.put(c.getConfigKey(), c.getConfigValue());
                }
            }
            for (java.util.Map.Entry<String, String> e : kv.entrySet()) {
                String key = e.getKey();
                if (!key.startsWith("collect.protocol.") || !key.endsWith(".port")) continue;
                String code = key.substring("collect.protocol.".length(), key.length() - ".port".length());
                putPortIfValid(out, code, e.getValue());
            }
            // Syslog UDP/TCP/TLS：设置中心与协议页共用同一端口，设置中心优先
            putPortIfValid(out, "SYSLOG_UDP", kv.get("netty.syslog.udp-port"));
            putPortIfValid(out, "SYSLOG_TCP", kv.get("netty.syslog.tcp-port"));
            putPortIfValid(out, "SYSLOG_TLS", kv.get("netty.syslog.tls-port"));
        } catch (Exception ignored) { /* 配置表不可用时回落默认端口 */ }
        return out;
    }

    private void putPortIfValid(java.util.Map<String, Integer> out, String code, String raw) {
        if (CollectProtocol.of(code) == null || raw == null) return;
        try {
            int port = Integer.parseInt(raw.trim());
            if (port >= 1 && port <= 65535) out.put(code, port);
        } catch (NumberFormatException ignored) { /* 非法值忽略，回落默认端口 */ }
    }

    @Operation(summary = "支持的采集协议（含当前端口与接入方式）")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','SYS_ADMIN')")
    @GetMapping("/protocols")
    public Result<List<Map<String, Object>>> protocols() {
        java.util.Map<String, Integer> portOverrides = protocolPortOverrides();
        List<Map<String, Object>> list = new ArrayList<>();
        for (CollectProtocol p : CollectProtocol.values()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("code", p.name());
            m.put("label", p.label());
            m.put("active", p.active());
            m.put("usage", p.usage());
            m.put("available", adapterRegistry.supports(p.name()));
            m.put("port", portOverrides.getOrDefault(p.name(), p.defaultPort()));
            m.put("defaultPort", p.defaultPort());
            m.put("accessMode", p.accessMode());
            list.add(m);
        }
        return Result.ok(list);
    }

    @Operation(summary = "修改协议端口（持久化到系统配置，Syslog UDP/TCP/TLS 保存后动态重绑即时生效）")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @PutMapping("/protocols/{code}/port")
    public Result<Map<String, Object>> updateProtocolPort(@PathVariable String code,
                                                          @RequestBody Map<String, Object> body,
                                                          java.security.Principal principal) {
        CollectProtocol p = CollectProtocol.of(code);
        if (p == null) return Result.fail(404, "协议不存在: " + code);
        Object raw = body == null ? null : body.get("port");
        int port;
        try {
            port = Integer.parseInt(String.valueOf(raw));
        } catch (Exception e) {
            return Result.fail(400, "端口必须为 1-65535 的整数");
        }
        if (port < 1 || port > 65535) return Result.fail(400, "端口必须在 1-65535 之间");

        String operator = principal == null ? "system" : principal.getName();
        // Syslog UDP/TCP 端口与系统设置中心共用同一配置键，保证一处修改两处一致
        java.util.Set<String> keys = new java.util.LinkedHashSet<>();
        keys.add(p.portConfigKey());
        if (p == CollectProtocol.SYSLOG_UDP) keys.add("netty.syslog.udp-port");
        if (p == CollectProtocol.SYSLOG_TCP) keys.add("netty.syslog.tcp-port");
        if (p == CollectProtocol.SYSLOG_TLS) keys.add("netty.syslog.tls-port");
        for (String key : keys) {
            SysConfig row = configMapper.selectByKey(key);
            if (row == null) {
                SysConfig insert = new SysConfig();
                insert.setConfigKey(key);
                insert.setConfigValue(String.valueOf(port));
                insert.setCategory("network");
                insert.setDescription("接入协议 " + p.label() + " 端口");
                insert.setUpdateBy(operator);
                insert.setUpdateTime(java.time.LocalDateTime.now());
                configMapper.insert(insert);
            } else {
                row.setConfigValue(String.valueOf(port));
                row.setUpdateBy(operator);
                row.setUpdateTime(java.time.LocalDateTime.now());
                configMapper.updateById(row);
            }
        }
        // 动态重绑监听端口，免重启；失败时引擎已回滚旧端口
        boolean applied = true;
        if (p == CollectProtocol.SYSLOG_UDP) {
            applied = udpSyslogServer.rebind(port);
        } else if (p == CollectProtocol.SYSLOG_TCP) {
            applied = tcpSyslogServer.rebind(port);
        } else if (p == CollectProtocol.SYSLOG_TLS) {
            applied = tlsSyslogServer.rebind(port);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("code", p.name());
        out.put("port", port);
        out.put("applied", applied);
        out.put("restartRequired", !applied);
        return Result.ok(out);
    }

    @Operation(summary = "下载 Syslog TLS 证书（PEM），供设备侧信任")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','SYS_ADMIN')")
    @GetMapping(value = "/protocols/SYSLOG_TLS/cert", produces = "application/x-pem-file")
    public ResponseEntity<byte[]> syslogTlsCert() {
        try {
            String path = env.getProperty("netty.syslog.tls.keystore",
                    "/opt/log-audit/backend/syslog-tls.p12");
            String password = env.getProperty("netty.syslog.tls.password", "AuditTls@2026");
            String alias = env.getProperty("netty.syslog.tls.alias", "syslogtls");
            java.nio.file.Path p = java.nio.file.Path.of(path);
            if (!java.nio.file.Files.exists(p)) {
                return ResponseEntity.status(404).body("证书尚未生成（服务启动后自动生成）".getBytes(StandardCharsets.UTF_8));
            }
            KeyStore ks = KeyStore.getInstance("PKCS12");
            try (java.io.InputStream in = java.nio.file.Files.newInputStream(p)) {
                ks.load(in, password.toCharArray());
            }
            java.security.cert.Certificate cert = ks.getCertificate(alias);
            if (cert == null) {
                return ResponseEntity.status(404).body("证书别名不存在".getBytes(StandardCharsets.UTF_8));
            }
            String pem = "-----BEGIN CERTIFICATE-----\n"
                    + java.util.Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(cert.getEncoded())
                    + "\n-----END CERTIFICATE-----\n";
            return ResponseEntity.ok()
                    .header("Content-Disposition", "attachment; filename=\"syslog-tls-cert.pem\"")
                    .body(pem.getBytes(StandardCharsets.US_ASCII));
        } catch (Exception e) {
            return ResponseEntity.status(500).body(("证书读取失败: " + e.getMessage()).getBytes(StandardCharsets.UTF_8));
        }
    }

    @Operation(summary = "覆盖品牌/型号统计（设备识别库）")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','SYS_ADMIN')")
    @GetMapping("/catalog")
    public Result<Map<String, Object>> catalog() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("brandCount", deviceCatalog.brandCount());
        m.put("modelCount", deviceCatalog.modelCount());
        m.put("categories", deviceCatalog.categoryStats());
        m.put("brands", deviceCatalog.brands());
        return Result.ok(m);
    }

    @Operation(summary = "按日志内容识别品牌/型号")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','SYS_ADMIN')")
    @PostMapping("/identify")
    public Result<Object> identify(@RequestBody Map<String, String> body) {
        var id = deviceCatalog.identify(body.get("content"), body.get("hostname"));
        return Result.ok(id);
    }

    private String validate(CollectDatasource ds) {
        if (ds.getSourceName() == null || ds.getSourceName().isBlank()) {
            return "数据源名称不能为空";
        }
        if (ds.getSourceName().length() > 120) {
            return "数据源名称过长";
        }
        CollectProtocol p = CollectProtocol.of(ds.getProtocol());
        if (p == null) {
            return "采集协议非法";
        }
        if (!adapterRegistry.supports(p.name())) {
            return "协议适配器未就绪: " + p.name();
        }
        if (ds.getPort() != null && (ds.getPort() < 0 || ds.getPort() > 65535)) {
            return "端口非法";
        }
        if (ds.getConfigJson() != null && ds.getConfigJson().length() > 20000) {
            return "协议参数过长";
        }
        return null;
    }

    private static String newToken() {
        byte[] b = new byte[32];
        RANDOM.nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    private static String sha256(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(64);
            for (byte x : digest) {
                sb.append(Character.forDigit((x >> 4) & 0xF, 16)).append(Character.forDigit(x & 0xF, 16));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("令牌摘要计算失败", e);
        }
    }
}
