package com.audit.controller;

import com.audit.common.PageResult;
import com.audit.common.Result;
import com.audit.entity.Asset;
import com.audit.mapper.AssetMapper;
import com.audit.utils.IpUtils;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;

@Tag(name = "资产管理", description = "资产台账")
@RestController
@RequestMapping("/assets")
@RequiredArgsConstructor
public class AssetController {

    private static final long MAX_PAGE_SIZE = 200;
    private static final List<String> ASSET_TYPES = Arrays.asList(
            "网络设备", "安全设备", "服务器", "数据库", "应用", "终端");

    private final AssetMapper assetMapper;
    /** 资产组合分页/统计聚合（AssetMapper 基础 CRUD 之外的查询，参数绑定无拼接） */
    private final JdbcTemplate jdbc;

    @Operation(summary = "分页查询资产")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','SYS_ADMIN','AUDIT_ADMIN')")
    @GetMapping("/page")
    public Result<PageResult<Asset>> page(@RequestParam(defaultValue = "1") long page,
                                          @RequestParam(defaultValue = "20") long size,
                                          @RequestParam(required = false) String keyword,
                                          @RequestParam(required = false) String assetType,
                                          @RequestParam(required = false) Integer classifiedLevel,
                                          @RequestParam(required = false) String lifecycleStatus) {
        long safePage = Math.max(1, page);
        long safeSize = Math.max(1, Math.min(size, MAX_PAGE_SIZE));
        StringBuilder where = new StringBuilder(" WHERE deleted = 0");
        List<Object> args = new ArrayList<>();
        if (keyword != null && !keyword.isBlank()) {
            String kw = keyword.length() > 128 ? keyword.substring(0, 128) : keyword;
            where.append(" AND (asset_name LIKE CONCAT('%', ?, '%') OR asset_ip LIKE CONCAT('%', ?, '%'))");
            args.add(kw);
            args.add(kw);
        }
        if (assetType != null && !assetType.isBlank()) {
            where.append(" AND asset_type = ?");
            args.add(assetType);
        }
        if (classifiedLevel != null && classifiedLevel >= 1 && classifiedLevel <= 5) {
            where.append(" AND classified_level = ?");
            args.add(classifiedLevel);
        }
        if (lifecycleStatus != null && Set.of("DISCOVERED", "ACTIVE", "IDLE", "RETIRED").contains(lifecycleStatus)) {
            where.append(" AND lifecycle_status = ?");
            args.add(lifecycleStatus);
        }
        List<Asset> list = jdbc.query(
                "SELECT " + ASSET_COLUMNS + " FROM asset" + where
                        + " ORDER BY create_time DESC LIMIT " + ((safePage - 1) * safeSize) + ", " + safeSize,
                (rs, i) -> mapAsset(rs), args.toArray());
        Long total = jdbc.queryForObject("SELECT COUNT(*) FROM asset" + where, Long.class, args.toArray());
        return Result.ok(PageResult.of(list, total == null ? 0 : total, safePage, safeSize));
    }

    private static final String ASSET_COLUMNS =
            "id, asset_name, asset_ip, asset_type, vendor, model, os, owner, importance, status, "
                    + "classified_level, lifecycle_status, health_status, risk_score, alert_count, discover_source, "
                    + "last_seen_time, update_time, location, tags, create_time, deleted";

    private static Asset mapAsset(java.sql.ResultSet rs) throws java.sql.SQLException {
        Asset a = new Asset();
        a.setId(rs.getLong("id"));
        a.setAssetName(rs.getString("asset_name"));
        a.setAssetIp(rs.getString("asset_ip"));
        a.setAssetType(rs.getString("asset_type"));
        a.setVendor(rs.getString("vendor"));
        a.setModel(rs.getString("model"));
        a.setOs(rs.getString("os"));
        a.setOwner(rs.getString("owner"));
        a.setImportance(rs.getObject("importance") == null ? null : rs.getInt("importance"));
        a.setStatus(rs.getObject("status") == null ? null : rs.getInt("status"));
        a.setLocation(rs.getString("location"));
        a.setTags(rs.getString("tags"));
        a.setRiskScore(rs.getObject("risk_score") == null ? null : rs.getInt("risk_score"));
        a.setClassifiedLevel(rs.getObject("classified_level") == null ? null : rs.getInt("classified_level"));
        a.setLifecycleStatus(rs.getString("lifecycle_status"));
        a.setHealthStatus(rs.getString("health_status"));
        a.setAlertCount(rs.getObject("alert_count") == null ? null : rs.getInt("alert_count"));
        a.setDiscoverSource(rs.getString("discover_source"));
        java.sql.Timestamp ls = rs.getTimestamp("last_seen_time");
        a.setLastSeenTime(ls == null ? null : ls.toLocalDateTime());
        java.sql.Timestamp ct = rs.getTimestamp("create_time");
        a.setCreateTime(ct == null ? null : ct.toLocalDateTime());
        java.sql.Timestamp ut = rs.getTimestamp("update_time");
        a.setUpdateTime(ut == null ? null : ut.toLocalDateTime());
        a.setDeleted(rs.getInt("deleted"));
        return a;
    }

    @Operation(summary = "资产统计")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','SYS_ADMIN','AUDIT_ADMIN')")
    @GetMapping("/statistics")
    public Result<java.util.Map<String, Object>> statistics() {
        long total = assetMapper.countAll();
        long online = assetMapper.countByStatus(1);
        Long core = jdbc.queryForObject("SELECT COUNT(*) FROM asset WHERE deleted = 0 AND importance >= 4", Long.class);
        Long classified = jdbc.queryForObject("SELECT COUNT(*) FROM asset WHERE deleted = 0 AND classified_level >= 3", Long.class);
        Long risk = jdbc.queryForObject("SELECT COUNT(*) FROM asset WHERE deleted = 0 AND risk_score >= 40", Long.class);
        java.util.Map<String, Object> m = new java.util.LinkedHashMap<>();
        m.put("total", total);
        m.put("online", online);
        m.put("offline", Math.max(0, total - online));
        m.put("core", core == null ? 0 : core);
        m.put("classified", classified == null ? 0 : classified);
        m.put("risk", risk == null ? 0 : risk);
        return Result.ok(m);
    }

    @Operation(summary = "保存资产")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR')")
    @PostMapping("/save")
    public Result<Void> save(@RequestBody Asset asset) {
        String error = validate(asset);
        if (error != null) {
            return Result.fail(400, error);
        }
        if (asset.getId() == null) {
            asset.setDeleted(0);
            assetMapper.insert(asset);
        } else {
            if (assetMapper.selectById(asset.getId()) == null) {
                return Result.fail(404, "资产不存在");
            }
            // 白名单更新：禁止客户端改写主键/逻辑删除/创建时间等字段
            Asset update = new Asset();
            update.setId(asset.getId());
            update.setAssetName(asset.getAssetName());
            update.setAssetIp(asset.getAssetIp());
            update.setAssetType(asset.getAssetType());
            update.setVendor(asset.getVendor());
            update.setModel(asset.getModel());
            update.setOs(asset.getOs());
            update.setOwner(asset.getOwner());
            update.setImportance(asset.getImportance());
            update.setStatus(asset.getStatus());
            update.setLocation(asset.getLocation());
            update.setTags(asset.getTags());
            // 统一纳管字段（白名单更新，禁止改写主键/删除标记/创建时间）
            update.setClassifiedLevel(asset.getClassifiedLevel());
            update.setLifecycleStatus(asset.getLifecycleStatus());
            update.setHealthStatus(asset.getHealthStatus());
            update.setDiscoverSource(asset.getDiscoverSource());
            update.setUpdateTime(java.time.LocalDateTime.now());
            assetMapper.updateById(update);
        }
        return Result.ok();
    }

    @Operation(summary = "删除资产")
    @PreAuthorize("hasRole('ADMIN')")
    @DeleteMapping("/{id}")
    public Result<Void> delete(@PathVariable Long id) {
        if (assetMapper.selectById(id) == null) {
            return Result.fail(404, "资产不存在");
        }
        assetMapper.deleteById(id);
        return Result.ok();
    }

    private static String validate(Asset a) {
        if (a.getAssetName() == null || a.getAssetName().isBlank() || a.getAssetName().length() > 128) {
            return "资产名称不能为空且不超过 128 字符";
        }
        if (a.getAssetIp() != null && !a.getAssetIp().isBlank() && !IpUtils.isIpLiteral(a.getAssetIp())) {
            return "资产 IP 格式非法";
        }
        if (a.getAssetType() != null && !a.getAssetType().isBlank() && !ASSET_TYPES.contains(a.getAssetType())) {
            return "资产类型非法";
        }
        if (a.getImportance() != null && (a.getImportance() < 1 || a.getImportance() > 5)) {
            return "重要程度必须为 1-5";
        }
        if (a.getClassifiedLevel() != null && (a.getClassifiedLevel() < 1 || a.getClassifiedLevel() > 5)) {
            return "等保定级必须为 1-5";
        }
        if (a.getStatus() != null && a.getStatus() != 0 && a.getStatus() != 1) {
            return "状态仅允许 0 或 1";
        }
        if (tooLong(a.getVendor(), 64) || tooLong(a.getModel(), 64) || tooLong(a.getOs(), 64)
                || tooLong(a.getOwner(), 64)
                || tooLong(a.getLocation(), 128) || tooLong(a.getTags(), 255)) {
            return "字段长度超出限制";
        }
        return null;
    }

    private static boolean tooLong(String v, int max) {
        return v != null && v.length() > max;
    }
}
