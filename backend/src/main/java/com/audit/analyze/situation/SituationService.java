package com.audit.analyze.situation;

import com.audit.mapper.AlertEventMapper;
import com.audit.mapper.AssetMapper;
import com.audit.mapper.AuditLogMapper;
import com.audit.mapper.SecurityRuleMapper;
import com.audit.query.AlertEventQuery;
import com.audit.query.AuditLogQuery;
import com.audit.security.DataScopeHelper;
import com.audit.service.AlertService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.*;

/** 态势感知：日志 / 资产 / 告警 / 合规 / 报表 / 节点多维综合视图 */
@Service
@RequiredArgsConstructor
public class SituationService {

    private final SituationMapper situationMapper;
    private final AuditLogMapper auditLogMapper;
    private final AlertEventMapper alertEventMapper;
    private final AssetMapper assetMapper;
    private final SecurityRuleMapper ruleMapper;
    private final AlertService alertService;

    /** 分级分权：大屏统计必须与列表/详情同口径，否则普通用户可从汇总值推断越权数据规模 */
    private final DataScopeHelper dataScopeHelper;

    /** 大屏一站式聚合（一次调用取全部维度） */
    public Map<String, Object> all() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("log", logDimension());
        m.put("asset", assetDimension());
        m.put("alert", alertDimension());
        m.put("compliance", complianceDimension());
        m.put("report", reportDimension());
        m.put("node", nodeDimension());
        return m;
    }

    public Map<String, Object> overview() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.putAll(logDimension());
        m.putAll(assetDimension());
        m.putAll(alertDimension());
        return m;
    }

    /** 日志留存状态（/situation/retention 使用，趋势按数据范围收敛） */
    public Map<String, Object> retention() {
        DataScopeHelper.Scope scope = dataScopeHelper.current();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("summary", situationMapper.archiveSummary());
        m.put("byVolume", situationMapper.retentionByVolume());
        m.put("trend", situationMapper.logRetentionTrend(scope));
        return m;
    }

    /** 资产风险 TOP10（资产表暂无部门归属列，按全局口径返回） */
    public List<Map<String, Object>> topRiskAssets() {
        return situationMapper.topRiskAssets();
    }

    private Map<String, Object> logDimension() {
        DataScopeHelper.Scope scope = dataScopeHelper.current();
        Map<String, Object> m = new LinkedHashMap<>();
        AuditLogQuery totalQuery = new AuditLogQuery();
        totalQuery.scope = scope;
        long total = auditLogMapper.countAll(totalQuery);
        // 口径修复：与 DashboardServiceImpl 保持一致，"今日日志"按日志真实时间（log_time）统计，
        // 而非入库时间（create_time）——避免补采/积压入库时把历史日志错算进今日。
        AuditLogQuery todayQuery = new AuditLogQuery();
        todayQuery.scope = scope;
        todayQuery.startTime = LocalDateTime.now().truncatedTo(ChronoUnit.DAYS);
        long today = auditLogMapper.countSince(todayQuery);
        Map<String, Object> arch = nullToEmpty(situationMapper.archiveSummary());
        long archived = n(arch.get("archivedRecords"));
        long raw = n(arch.get("rawBytes")), compressed = n(arch.get("compressedBytes"));
        Map<String, Object> earliest = nullToEmpty(situationMapper.earliestLogTime(scope));
        Object e = earliest.get("earliest");
        long retainedDays = 0;
        if (e instanceof java.sql.Timestamp ts) {
            retainedDays = Math.max(0, ChronoUnit.DAYS.between(ts.toLocalDateTime().toLocalDate(), LocalDateTime.now().toLocalDate()));
        } else if (e instanceof LocalDateTime dt) {
            retainedDays = Math.max(0, ChronoUnit.DAYS.between(dt.toLocalDate(), LocalDateTime.now().toLocalDate()));
        } else if (e instanceof String s && s.length() >= 10) {
            try {
                retainedDays = Math.max(0, ChronoUnit.DAYS.between(
                        LocalDateTime.parse(s.length() > 19 ? s.substring(0, 19) : s).toLocalDate(),
                        LocalDateTime.now().toLocalDate()));
            } catch (Exception ignored) { }
        }
        m.put("totalLogs", total);
        m.put("todayLogs", today);
        m.put("archivedRecords", archived);
        m.put("archiveCount", n(arch.get("archiveCount")));
        m.put("rawBytes", raw);
        m.put("compressedBytes", compressed);
        m.put("compressionRatio", raw > 0 ? Math.round((1 - (double) compressed / raw) * 1000) / 10.0 : 0);
        m.put("retainedDays", retainedDays);
        m.put("retentionTrend", situationMapper.logRetentionTrend(scope));
        m.put("retentionByVolume", situationMapper.retentionByVolume());
        return m;
    }

    private Map<String, Object> assetDimension() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("assetCount", assetMapper.countAll());
        m.put("riskAssets", situationMapper.topRiskAssets());
        m.put("levelDistribution", fillLevels(situationMapper.assetLevelDistribution()));
        m.put("lifecycleDistribution", situationMapper.assetLifecycleDistribution());
        return m;
    }

    private Map<String, Object> alertDimension() {
        Map<String, Object> m = new LinkedHashMap<>();
        Map<String, Object> stats = alertService.statistics();
        long total = n(stats.get("total")), pending = n(stats.get("pending"));
        m.put("totalAlerts", total);
        m.put("pendingAlerts", pending);
        m.put("handledAlerts", Math.max(0, total - pending));
        m.put("handleRate", total > 0 ? Math.round((total - pending) * 1000.0 / total) / 10.0 : 0);
        // 高危告警：按等级聚合后汇总 threat_level >= 4 的计数（必须带数据范围，避免统计口径越权）
        AlertEventQuery levelQuery = new AlertEventQuery();
        levelQuery.scope = dataScopeHelper.current();
        long highRisk = 0;
        for (Map<String, Object> row : alertEventMapper.countByLevelScoped(levelQuery)) {
            Object lv = row.get("threatLevel");
            if (lv instanceof Number num && num.intValue() >= 4) highRisk += n(row.get("cnt"));
        }
        m.put("highRiskAlerts", highRisk);
        m.put("handlingDistribution", situationMapper.alertHandlingDistribution(levelQuery.scope));
        return m;
    }

    private Map<String, Object> complianceDimension() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("latest", situationMapper.latestCompliance());
        m.put("ruleCount", ruleMapper.countAll());
        return m;
    }

    private Map<String, Object> reportDimension() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("templateCount", n(nullToEmpty(situationMapper.templateCount()).get("cnt")));
        m.put("generatedCount", n(nullToEmpty(situationMapper.reportRecordCount()).get("cnt")));
        return m;
    }

    private Map<String, Object> nodeDimension() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("onlineAgents", n(nullToEmpty(situationMapper.onlineAgentCount()).get("cnt")));
        return m;
    }

    /** 等保定级 1-5 全量骨架，避免图表断点 */
    private static List<Map<String, Object>> fillLevels(List<Map<String, Object>> rows) {
        Map<Integer, Long> counts = new HashMap<>();
        if (rows != null) {
            for (Map<String, Object> r : rows) {
                Object lv = r.get("level"), cnt = r.get("cnt");
                if (lv instanceof Number l && cnt instanceof Number c) counts.put(l.intValue(), c.longValue());
            }
        }
        List<Map<String, Object>> out = new ArrayList<>();
        for (int i = 1; i <= 5; i++) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("level", i);
            item.put("name", "等保" + i + "级");
            item.put("cnt", counts.getOrDefault(i, 0L));
            out.add(item);
        }
        return out;
    }

    private static Map<String, Object> nullToEmpty(Map<String, Object> m) {
        return m == null ? Map.of() : m;
    }

    private static long n(Object v) {
        return v instanceof Number num ? num.longValue() : 0L;
    }
}
