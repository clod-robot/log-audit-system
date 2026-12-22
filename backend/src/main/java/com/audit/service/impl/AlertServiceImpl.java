package com.audit.service.impl;

import com.audit.common.PageResult;
import com.audit.concurrent.MetricsCollector;
import com.audit.analyze.response.ResponseOrchestrator;
import com.audit.soar.PlaybookEngine;
import com.audit.detection.AlertSuppressionService;
import com.audit.entity.AlertEvent;
import com.audit.incident.IncidentService;
import com.audit.mapper.AlertEventMapper;
import com.audit.notify.NotificationDispatcher;
import com.audit.query.AlertEventQuery;
import com.audit.security.DataScopeHelper;
import com.audit.service.AlertService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.*;

@Slf4j
@Service
@RequiredArgsConstructor
public class AlertServiceImpl implements AlertService {

    private final AlertEventMapper alertEventMapper;
    private final NotificationDispatcher notificationDispatcher;
    private final ResponseOrchestrator responseOrchestrator;
    /** 分级分权数据面：SELF 范围仅可见与己账号相关的告警 */
    private final DataScopeHelper dataScopeHelper;
    /** R2 事件中心：MTTR 等运营指标 */
    private final IncidentService incidentService;
    /** R2 误报治理：生效中的抑制规则计数 */
    private final AlertSuppressionService suppressionService;
    /** R4 SOAR：告警自动触发剧本（异步执行） */
    private final PlaybookEngine playbookEngine;
    /** 后置链路失败计数（可观测性，审查项 B3） */
    @Autowired(required = false)
    private MetricsCollector metrics;

    @Override
    public void createAlert(AlertEvent alert) {
        alertEventMapper.insert(alert);
        // R2 事件中心：告警按 同实体/同规则族/同 ATT&CK 战术 在时间窗内归并（失败不影响告警落库与通知）
        try {
            incidentService.onAlert(alert);
        } catch (Exception e) {
            posthookFailed(alert.getId(), "事件归并", e);
        }
        // 多渠道通知分发（站内消息必达，邮件/短信/Webhook 异步尽力而为）
        try {
            notificationDispatcher.onAlert(alert);
        } catch (Exception e) {
            posthookFailed(alert.getId(), "通知分发", e);
        }
        // 响应联动：防火墙/EDR 自动处置（策略配置后生效，异步执行）
        try {
            responseOrchestrator.onAlert(alert);
        } catch (Exception e) {
            posthookFailed(alert.getId(), "响应联动", e);
        }
        // R4 SOAR：匹配启用且自动执行的剧本（异步执行，失败不影响告警落库）
        try {
            playbookEngine.onAlert(alert);
        } catch (Exception e) {
            posthookFailed(alert.getId(), "SOAR自动触发", e);
        }
    }


    /** 后置链路异常：记录 warn 日志并计入 MetricsCollector（alerts.posthook_failed），不阻断其余链路 */
    private void posthookFailed(Long alertId, String stage, Exception e) {
        log.warn("告警后置处理-{}失败 alertId={}: {}", stage, alertId, e.toString());
        if (metrics != null) {
            metrics.increment("alerts.posthook_failed");
        }
    }

    @Override
    public PageResult<AlertEvent> page(Map<String, Object> query, long page, long size) {
        AlertEventQuery q = new AlertEventQuery();
        // 分级分权数据面：SELF 仅可见与自己账号相关的告警，NODE 无归属列时默认拒绝
        q.scope = dataScopeHelper.current();
        String keyword = str(query.get("keyword"));
        if (keyword != null && !keyword.isBlank()) {
            q.keyword = keyword.length() > 128 ? keyword.substring(0, 128) : keyword;
        }
        // 未填写的筛选项会以空字符串提交，按“未提供”处理（否则会拼出 = '' 查不到数据）
        q.threatLevel = blank(query.get("threatLevel")) ? null : num(query.get("threatLevel"));
        q.status = blank(query.get("status")) ? null : num(query.get("status"));
        q.alertType = nz(query.get("alertType"));
        q.offset = Math.max(0, (page - 1) * size);
        q.limit = size;
        long total = alertEventMapper.countSearch(q);
        List<AlertEvent> records = total == 0 ? List.of() : alertEventMapper.search(q);
        return PageResult.of(records, total, page, size);
    }

    @Override
    public boolean handle(Long id, Integer status, String handleBy, String remark) {
        // 处置前必须校验当前用户对该告警的可见范围，防止通过枚举 id 处置越权数据
        AlertEventQuery visible = new AlertEventQuery();
        visible.id = id;
        visible.scope = dataScopeHelper.current();
        if (id == null || alertEventMapper.searchByIdScoped(visible) == null) {
            return false;
        }
        AlertEvent a = new AlertEvent();
        a.setId(id);
        a.setStatus(status);
        a.setHandleBy(handleBy);
        a.setHandleRemark(remark);
        alertEventMapper.updateById(a);
        return true;
    }

    @Override
    public Map<String, Object> statistics() {
        Map<String, Object> result = new HashMap<>();
        // 统计同样必须带数据范围，否则普通用户可从统计值推断全量告警规模
        AlertEventQuery q = new AlertEventQuery();
        q.scope = dataScopeHelper.current();
        result.put("byLevel", alertEventMapper.countByLevelScoped(q));

        AlertEventQuery totalQ = new AlertEventQuery();
        totalQ.scope = dataScopeHelper.current();
        result.put("total", alertEventMapper.countAll(totalQ));

        AlertEventQuery pendingQ = new AlertEventQuery();
        pendingQ.scope = dataScopeHelper.current();
        pendingQ.status = 0;
        result.put("pending", alertEventMapper.countByStatus(pendingQ));
        return result;
    }

    @Override
    public boolean feedback(Long id, String verdict, String operator, String remark) {
        if (!"TRUE_POSITIVE".equals(verdict) && !"FALSE_POSITIVE".equals(verdict)) {
            throw new IllegalArgumentException("verdict 仅允许 TRUE_POSITIVE / FALSE_POSITIVE");
        }
        AlertEventQuery visible = new AlertEventQuery();
        visible.id = id;
        visible.scope = dataScopeHelper.current();
        AlertEvent current = id == null ? null : alertEventMapper.searchByIdScoped(visible);
        if (current == null) {
            return false;
        }
        AlertEvent a = new AlertEvent();
        a.setId(id);
        a.setFeedback(verdict);
        a.setFeedbackBy(operator);
        a.setFeedbackTime(LocalDateTime.now());
        // 判误报：未处置（0/1）的告警同步置为已忽略（2），并记录处置备注；已闭环（3）保持原状态
        if ("FALSE_POSITIVE".equals(verdict) && current.getStatus() != null
                && (current.getStatus() == 0 || current.getStatus() == 1)) {
            a.setStatus(2);
            a.setHandleBy(operator);
            if (remark != null && !remark.isBlank()) {
                a.setHandleRemark(remark.length() > 500 ? remark.substring(0, 500) : remark);
            }
        }
        alertEventMapper.updateById(a);
        return true;
    }

    @Override
    public Map<String, Object> governanceOverview(Integer days) {
        int d = days == null || days <= 0 ? 30 : Math.min(days, 365);
        AlertEventQuery q = new AlertEventQuery();
        q.from = LocalDateTime.now().minusDays(d);
        q.scope = dataScopeHelper.current();
        Map<String, Object> stats = alertEventMapper.feedbackStats(q);
        long total = longVal(stats, "total");
        long tp = longVal(stats, "tp");
        long fp = longVal(stats, "fp");
        long undecided = Math.max(0, total - tp - fp);
        long mttd = longVal(stats, "mttdSeconds");

        Map<String, Object> inc = incidentService.statistics(d);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("days", d);
        out.put("total", total);
        out.put("tp", tp);
        out.put("fp", fp);
        out.put("undecided", undecided);
        out.put("fpRate", total > 0 ? Math.round(fp * 10000.0 / total) / 100.0 : 0.0);
        out.put("mttdSeconds", mttd);
        out.put("mttrSeconds", inc.getOrDefault("mttrSeconds", 0L));
        out.put("incidentsOpen", inc.getOrDefault("open", 0L));
        out.put("incidentsOverdue", inc.getOrDefault("overdue", 0L));
        out.put("activeSuppressions", suppressionService.activeCount());
        return out;
    }

    @Override
    public List<Map<String, Object>> governanceRules(Integer days, Integer limit) {
        int d = days == null || days <= 0 ? 30 : Math.min(days, 365);
        int n = limit == null || limit <= 0 ? 10 : Math.min(limit, 50);
        AlertEventQuery q = new AlertEventQuery();
        q.from = LocalDateTime.now().minusDays(d);
        q.scope = dataScopeHelper.current();
        List<Map<String, Object>> rows = alertEventMapper.ruleGovernance(q, n);
        List<Map<String, Object>> out = new ArrayList<>();
        if (rows == null) return out;
        for (Map<String, Object> row : rows) {
            if (row == null) continue;
            long total = longVal(row, "total");
            long tp = longVal(row, "tp");
            long fp = longVal(row, "fp");
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("ruleId", row.get("ruleId"));
            item.put("ruleName", row.get("ruleName"));
            item.put("total", total);
            item.put("tp", tp);
            item.put("fp", fp);
            item.put("undecided", Math.max(0, total - tp - fp));
            item.put("fpRate", total > 0 ? Math.round(fp * 10000.0 / total) / 100.0 : 0.0);
            out.add(item);
        }
        return out;
    }

    private static long longVal(Map<String, Object> m, String key) {
        if (m == null) return 0L;
        Object v = m.get(key);
        if (v instanceof Number n) return n.longValue();
        if (v == null) return 0L;
        try { return (long) Double.parseDouble(String.valueOf(v)); } catch (Exception e) { return 0L; }
    }

    private static String str(Object o) { return o == null ? null : String.valueOf(o); }

    private static String nz(Object o) {
        if (o == null) return null;
        String s = String.valueOf(o).trim();
        return s.isEmpty() ? null : s;
    }

    private static boolean blank(Object o) {
        return o == null || String.valueOf(o).isBlank();
    }

    private static Integer num(Object o) {
        if (o == null) return null;
        try { return Integer.valueOf(String.valueOf(o)); } catch (Exception e) { return null; }
    }
}
