package com.audit.service.impl;

import com.audit.entity.AlertEvent;
import com.audit.entity.Asset;
import com.audit.mapper.AlertEventMapper;
import com.audit.mapper.AssetMapper;
import com.audit.mapper.AuditLogMapper;
import com.audit.mapper.SecurityRuleMapper;
import com.audit.query.AlertEventQuery;
import com.audit.query.AuditLogQuery;
import com.audit.security.DataScopeHelper;
import com.audit.service.AlertService;
import com.audit.service.DashboardService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.*;

@Service
@RequiredArgsConstructor
public class DashboardServiceImpl implements DashboardService {

    private static final DateTimeFormatter HOUR_KEY = DateTimeFormatter.ofPattern("yyyy-MM-dd HH");
    private static final DateTimeFormatter LABEL = DateTimeFormatter.ofPattern("MM-dd HH:00");
    private static final Map<Integer, String> LEVEL_NAMES = Map.of(
            5, "严重", 4, "高危", 3, "中危", 2, "低危", 1, "信息");

    private final AuditLogMapper auditLogMapper;
    private final AlertEventMapper alertEventMapper;
    private final AlertService alertService;
    private final AssetMapper assetMapper;
    private final SecurityRuleMapper ruleMapper;
    /** 分级分权数据面：大屏聚合必须与列表查询使用同一范围口径 */
    private final DataScopeHelper dataScopeHelper;

    @Override
    public Map<String, Object> overview() {
        Map<String, Object> m = new HashMap<>();
        // 只统计一次，避免重复执行 4 次 COUNT
        Map<String, Object> stats = alertService.statistics();
        AuditLogQuery logQ = new AuditLogQuery();
        logQ.scope = dataScopeHelper.current();
        m.put("totalLogs", auditLogMapper.countAll(logQ));
        m.put("totalAlerts", stats.get("total"));
        m.put("pendingAlerts", stats.get("pending"));
        m.put("assetCount", assetMapper.countAll());
        m.put("onlineAssets", assetMapper.countByStatus(1));
        m.put("ruleCount", ruleMapper.countAll());
        // 按日志时间而非入库时间统计，避免补采历史日志被计入“今日日志”
        AuditLogQuery todayQ = new AuditLogQuery();
        todayQ.scope = dataScopeHelper.current();
        todayQ.startTime = LocalDateTime.now().truncatedTo(ChronoUnit.DAYS);
        m.put("todayLogs", auditLogMapper.countSince(todayQ));
        return m;
    }

    @Override
    public Map<String, Object> logTrend(int hours) {
        // 方法内钳制边界，避免内部调用传 0/负数时 from 晚于当前、图表空白
        hours = Math.max(1, Math.min(hours, 720));
        LocalDateTime endHour = LocalDateTime.now().truncatedTo(ChronoUnit.HOURS);
        LocalDateTime from = endHour.minusHours(hours - 1L);

        // 先按小时生成完整骨架（无数据的桶补 0），避免图表出现断点
        Map<String, Long> logBuckets = new LinkedHashMap<>();
        Map<String, Long> alertBuckets = new LinkedHashMap<>();
        for (int i = 0; i < hours; i++) {
            String key = from.plusHours(i).format(HOUR_KEY);
            logBuckets.put(key, 0L);
            alertBuckets.put(key, 0L);
        }

        AuditLogQuery logQ = new AuditLogQuery();
        logQ.scope = dataScopeHelper.current();
        logQ.startTime = from;
        fillBuckets(logBuckets, auditLogMapper.countByHourScoped(logQ));

        AlertEventQuery alertQ = new AlertEventQuery();
        alertQ.scope = dataScopeHelper.current();
        alertQ.from = from;
        fillBuckets(alertBuckets, alertEventMapper.countByHourScoped(alertQ));

        List<String> times = new ArrayList<>(hours);
        List<Long> logValues = new ArrayList<>(hours);
        List<Long> alertValues = new ArrayList<>(hours);
        for (Map.Entry<String, Long> e : logBuckets.entrySet()) {
            times.add(LocalDateTime.parse(e.getKey(), HOUR_KEY).format(LABEL));
            logValues.add(e.getValue());
            alertValues.add(alertBuckets.getOrDefault(e.getKey(), 0L));
        }
        Map<String, Object> m = new HashMap<>();
        m.put("times", times);
        m.put("logValues", logValues);
        m.put("alertValues", alertValues);
        return m;
    }

    @Override
    public List<Map<String, Object>> attackDistribution() {
        AlertEventQuery q = new AlertEventQuery();
        q.scope = dataScopeHelper.current();
        List<Map<String, Object>> raw = alertEventMapper.countByLevelScoped(q);
        Map<Integer, Long> counts = new HashMap<>();
        for (Map<String, Object> row : raw) {
            Object level = row.get("threatLevel");
            Object cnt = row.get("cnt");
            if (level instanceof Number n && cnt instanceof Number c) {
                counts.put(n.intValue(), c.longValue());
            }
        }
        List<Map<String, Object>> result = new ArrayList<>();
        for (int level = 5; level >= 1; level--) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("name", LEVEL_NAMES.get(level));
            item.put("value", counts.getOrDefault(level, 0L));
            item.put("level", level);
            result.add(item);
        }
        return result;
    }

    @Override
    public List<Map<String, Object>> alertTypeDistribution() {
        AlertEventQuery q = new AlertEventQuery();
        q.scope = dataScopeHelper.current();
        return mapRows(alertEventMapper.countByTypeScoped(q), "alertType");
    }

    @Override
    public List<Map<String, Object>> geoDistribution() {
        AlertEventQuery q = new AlertEventQuery();
        q.scope = dataScopeHelper.current();
        return mapRows(alertEventMapper.countByGeoScoped(q), "geoCountry");
    }

    /** 将分组查询行转换为 {name,value}，过滤空值并按数量降序 */
    private static List<Map<String, Object>> mapRows(List<Map<String, Object>> rows, String nameKey) {
        List<Map<String, Object>> result = new ArrayList<>();
        if (rows == null) {
            return result;
        }
        for (Map<String, Object> row : rows) {
            Object name = row.get(nameKey);
            Object cnt = row.get("cnt");
            if (name == null || !(cnt instanceof Number n)) {
                continue;
            }
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("name", String.valueOf(name));
            item.put("value", n.longValue());
            item.put("level", 4);
            result.add(item);
        }
        result.sort((a, b) -> Long.compare((Long) b.get("value"), (Long) a.get("value")));
        return result;
    }

    private static void fillBuckets(Map<String, Long> buckets, List<Map<String, Object>> rows) {
        if (rows == null) {
            return;
        }
        for (Map<String, Object> row : rows) {
            Object bucket = row.get("bucket");
            Object cnt = row.get("cnt");
            if (bucket instanceof String key && cnt instanceof Number n && buckets.containsKey(key)) {
                buckets.put(key, n.longValue());
            }
        }
    }
}
