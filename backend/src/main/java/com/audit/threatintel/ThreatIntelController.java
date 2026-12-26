package com.audit.threatintel;

import com.audit.common.PageResult;
import com.audit.common.Result;
import com.audit.entity.IocHit;
import com.audit.entity.ThreatFeed;
import com.audit.entity.ThreatIoc;
import com.audit.mapper.IocHitMapper;
import com.audit.mapper.ThreatFeedMapper;
import com.audit.mapper.ThreatIocMapper;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 威胁情报管理控制器：IOC CRUD/导入、情报源配置/拉取、命中记录、ATT&CK 覆盖度。
 */
@Tag(name = "威胁情报", description = "IOC 指标库、情报源拉取、命中取证与 ATT&CK 覆盖度")
@RestController
@RequestMapping("/threat-intel")
@RequiredArgsConstructor
public class ThreatIntelController {

    private static final long MAX_PAGE = 200;
    private static final int MAX_IMPORT_BYTES = 10 * 1024 * 1024; // 10MB
    private static final Set<String> FORMATS = Set.of("text", "csv", "json", "misp", "taxii");

    private final ThreatIntelService service;
    private final RetroHuntService retroHuntService;
    private final ThreatIocMapper iocMapper;
    private final ThreatFeedMapper feedMapper;
    private final IocHitMapper hitMapper;
    private final com.audit.security.DataScopeHelper dataScopeHelper;
    private final MispTaxiiClient externalClient;
    private final StixExportService stixExportService;
    private final ThreatFeedSecretService feedSecretService;

    // ---------- IOC 管理 ----------

    @Operation(summary = "IOC 分页查询")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN','SEC_ADMIN','AUDITOR')")
    @GetMapping("/iocs")
    public Result<PageResult<ThreatIoc>> iocs(@RequestParam(defaultValue = "1") long page,
                                              @RequestParam(defaultValue = "20") long size,
                                              @RequestParam(required = false) String iocType,
                                              @RequestParam(required = false) String source,
                                              @RequestParam(required = false) String keyword,
                                              @RequestParam(required = false) Integer enabled) {
        long p = Math.max(1, page);
        long s = Math.max(1, Math.min(size, MAX_PAGE));
        String kw = clean(keyword, 128);
        String type = clean(iocType, 16);
        String src = clean(source, 64);
        List<ThreatIoc> rows = iocMapper.searchPage((p - 1) * s, s, type, src, kw, enabled);
        long total = iocMapper.countSearch(type, src, kw, enabled);
        return Result.ok(PageResult.of(rows, total, p, s));
    }

    @Operation(summary = "新增 IOC")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN','SEC_ADMIN')")
    @PostMapping("/iocs")
    public Result<Map<String, Object>> addIoc(@RequestBody ThreatIoc ioc) {
        boolean ok = service.addIoc(ioc);
        return ok ? Result.ok(Map.of("cached", service.cacheSize())) : Result.fail(400, "IOC 类型或值非法");
    }

    @Operation(summary = "删除 IOC")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN','SEC_ADMIN')")
    @DeleteMapping("/iocs/{id}")
    public Result<Void> deleteIoc(@PathVariable Long id) {
        iocMapper.deleteById(id);
        service.refreshCache();
        return Result.ok();
    }

    @Operation(summary = "批量导入 IOC（text/csv/json）")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN','SEC_ADMIN')")
    @PostMapping("/iocs/import")
    public Result<Map<String, Object>> importIocs(@RequestBody Map<String, Object> body) {
        String content = str(body.get("content"));
        if (content == null || content.isEmpty()) return Result.fail(400, "导入内容为空");
        if (content.length() > MAX_IMPORT_BYTES) return Result.fail(400, "导入内容超过 10MB 限制");
        String format = str(body.get("format"));
        if (format == null || !FORMATS.contains(format.toLowerCase(Locale.ROOT))) {
            return Result.fail(400, "format 仅支持 text/csv/json");
        }
        String type = clean(str(body.get("iocType")), 16);
        String source = clean(str(body.get("source")), 64);
        String tactic = clean(str(body.get("attackTactic")), 64);
        int saved = service.importIocs(content, format, type,
                source == null ? "manual" : source, tactic);
        return Result.ok(Map.of("saved", saved, "cached", service.cacheSize()));
    }

    // ---------- 情报源 ----------

    @Operation(summary = "情报源列表")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN','SEC_ADMIN','AUDITOR')")
    @GetMapping("/feeds")
    public Result<List<ThreatFeed>> feeds() {
        List<ThreatFeed> rows = feedMapper.selectAll();
        if (rows != null) {
            for (ThreatFeed feed : rows) {
                // 存量明文首次读取时迁移为密文；接口一律返回脱敏占位符
                feedSecretService.migrateIfPlaintext(feed);
                feed.setAuthHeader(feedSecretService.mask(feed.getAuthHeader()));
            }
        }
        return Result.ok(rows);
    }

    @Operation(summary = "保存情报源（启用前须确认出站白名单已放通）")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @PostMapping("/feeds")
    public Result<Void> saveFeed(@RequestBody ThreatFeed feed) {
        if (feed == null || feed.getFeedCode() == null || feed.getFeedUrl() == null) {
            return Result.fail(400, "feedCode 与 feedUrl 必填");
        }
        if (!feed.getFeedUrl().startsWith("http://") && !feed.getFeedUrl().startsWith("https://")) {
            return Result.fail(400, "feedUrl 必须以 http:// 或 https:// 开头");
        }
        if (feed.getId() == null) {
            ThreatFeed exist = feedMapper.selectByCode(feed.getFeedCode());
            if (exist == null) {
                feed.setAuthHeader(feedSecretService.sealForSave(feed.getAuthHeader(), null));
                feedMapper.insert(feed);
            } else {
                feedSecretService.migrateIfPlaintext(exist);
                exist.setFeedUrl(feed.getFeedUrl());
                exist.setFeedFormat(feed.getFeedFormat());
                exist.setIocType(feed.getIocType());
                // 占位/空值保留旧密文，避免误清空
                exist.setAuthHeader(feedSecretService.sealForSave(feed.getAuthHeader(), exist.getAuthHeader()));
                exist.setEnabled(feed.getEnabled());
                exist.setPullIntervalMin(feed.getPullIntervalMin());
                feedMapper.updateById(exist);
            }
        } else {
            ThreatFeed exist = feedMapper.selectById(feed.getId());
            if (exist != null) {
                feedSecretService.migrateIfPlaintext(exist);
                feed.setAuthHeader(feedSecretService.sealForSave(feed.getAuthHeader(), exist.getAuthHeader()));
            } else {
                feed.setAuthHeader(feedSecretService.sealForSave(feed.getAuthHeader(), null));
            }
            feedMapper.updateById(feed);
        }
        return Result.ok();
    }

    @Operation(summary = "启用/停用情报源")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @PutMapping("/feeds/{id}/toggle")
    public Result<Void> toggleFeed(@PathVariable Long id, @RequestParam Integer enabled) {
        if (enabled == null || (enabled != 0 && enabled != 1)) return Result.fail(400, "enabled 仅允许 0/1");
        ThreatFeed feed = new ThreatFeed();
        feed.setId(id);
        feed.setEnabled(enabled);
        feedMapper.updateById(feed);
        return Result.ok();
    }

    @Operation(summary = "手动拉取单个情报源（走安全出站客户端）")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @PostMapping("/feeds/pull/{code}")
    public Result<Map<String, Object>> pull(@PathVariable String code) {
        try {
            int count = service.pullFeed(code);
            return Result.ok(Map.of("code", code, "imported", count));
        } catch (IllegalArgumentException e) {
            return Result.fail(404, e.getMessage());
        } catch (Exception e) {
            return Result.fail(500, "拉取失败: " + e.getMessage());
        }
    }

    // ---------- G7 外部情报源与 STIX 导出 ----------

    @Operation(summary = "拉取 MISP 事件（需配置 audit.threat-intel.misp.* 且放通出站白名单）")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @PostMapping("/pull/misp")
    public Result<Map<String, Object>> pullMisp() {
        try {
            return Result.ok(Map.of("imported", externalClient.pullMisp()));
        } catch (IllegalArgumentException | IllegalStateException e) {
            return Result.fail(400, e.getMessage());
        } catch (Exception e) {
            return Result.fail(500, "MISP 拉取失败: " + e.getMessage());
        }
    }

    @Operation(summary = "拉取 TAXII 2.1 STIX Bundle（需配置 audit.threat-intel.taxii.*）")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @PostMapping("/pull/taxii")
    public Result<Map<String, Object>> pullTaxii() {
        try {
            return Result.ok(Map.of("imported", externalClient.pullTaxii()));
        } catch (IllegalArgumentException | IllegalStateException e) {
            return Result.fail(400, e.getMessage());
        } catch (Exception e) {
            return Result.fail(500, "TAXII 拉取失败: " + e.getMessage());
        }
    }

    @Operation(summary = "IOC 导出 STIX 2.1 Bundle（只读，无出站调用）")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN','SEC_ADMIN','AUDITOR')")
    @GetMapping("/export/stix")
    public Result<Map<String, Object>> exportStix(@RequestParam(defaultValue = "10000") int limit) {
        return Result.ok(stixExportService.export(limit));
    }

    // ---------- 命中与统计 ----------

    @Operation(summary = "命中记录分页")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN','SEC_ADMIN','AUDITOR')")
    @GetMapping("/hits")
    public Result<PageResult<IocHit>> hits(@RequestParam(defaultValue = "1") long page,
                                           @RequestParam(defaultValue = "20") long size,
                                           @RequestParam(required = false) String iocType,
                                           @RequestParam(required = false) String keyword) {
        long p = Math.max(1, page);
        long s = Math.max(1, Math.min(size, MAX_PAGE));
        String type = clean(iocType, 16);
        String kw = clean(keyword, 128);
        // G4：按数据范围过滤（SELF 仅本人账号命中；NODE 默认拒绝）
        com.audit.security.DataScopeHelper.Scope scope = dataScopeHelper.current();
        List<IocHit> rows = hitMapper.searchPage((p - 1) * s, s, type, kw, scope);
        long total = hitMapper.countSearch(type, kw, scope);
        return Result.ok(PageResult.of(rows, total, p, s));
    }

    @Operation(summary = "情报总览与 ATT&CK 覆盖度")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN','SEC_ADMIN','AUDITOR')")
    @GetMapping("/overview")
    public Result<Map<String, Object>> overview() {
        return Result.ok(service.overview());
    }

    @Operation(summary = "ATT&CK 战术列表")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN','SEC_ADMIN','AUDITOR')")
    @GetMapping("/attack-tactics")
    public Result<List<Map<String, Object>>> tactics() {
        List<Map<String, Object>> out = new java.util.ArrayList<>();
        for (Map.Entry<String, String> e : AttackTactic.TACTICS.entrySet()) {
            out.add(Map.of("tactic", e.getKey(), "name", e.getValue()));
        }
        return Result.ok(out);
    }

    @Operation(summary = "IOC 回溯狩猎：对近 N 天历史日志检索命中（不传 iocIds 则遍历全部启用 IOC，受上限约束）")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN','SEC_ADMIN','AUDITOR')")
    @PostMapping("/retro-hunt")
    public Result<Map<String, Object>> retroHunt(@RequestBody(required = false) Map<String, Object> body) {
        Map<String, Object> b = body == null ? Map.of() : body;
        int days = 7;
        Object d = b.get("days");
        if (d != null) {
            try {
                days = Integer.parseInt(String.valueOf(d).trim());
            } catch (NumberFormatException e) {
                return Result.fail(400, "days 必须为整数");
            }
        }
        if (days < 1 || days > 90) {
            return Result.fail(400, "days 仅允许 1-90 天");
        }
        List<Long> ids = new java.util.ArrayList<>();
        Object rawIds = b.get("iocIds");
        if (rawIds instanceof java.util.Collection<?> c) {
            for (Object o : c) {
                if (o == null) continue;
                try {
                    ids.add(Long.valueOf(String.valueOf(o).trim()));
                } catch (NumberFormatException e) {
                    return Result.fail(400, "iocIds 含非法 ID");
                }
            }
        } else if (b.get("iocId") != null) {
            try {
                ids.add(Long.valueOf(String.valueOf(b.get("iocId")).trim()));
            } catch (NumberFormatException e) {
                return Result.fail(400, "iocId 非法");
            }
        }
        return Result.ok(ids.isEmpty() ? retroHuntService.huntAll(days) : retroHuntService.huntByIds(ids, days));
    }

    @Operation(summary = "手动刷新匹配缓存")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN','SEC_ADMIN')")
    @PostMapping("/refresh")
    public Result<Map<String, Object>> refresh() {
        int n = service.refreshCache();
        return Result.ok(Map.of("loaded", n, "cached", service.cacheSize()));
    }

    private static String clean(String v, int max) {
        if (v == null || v.isBlank()) return null;
        String t = v.trim();
        return t.length() > max ? t.substring(0, max) : t;
    }

    private static String str(Object o) {
        return o == null ? null : String.valueOf(o);
    }
}
