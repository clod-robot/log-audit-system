package com.audit.incident;

import com.audit.common.PageResult;
import com.audit.entity.AlertEvent;
import com.audit.entity.Incident;
import com.audit.entity.IncidentTimeline;
import com.audit.entity.SecurityRule;
import com.audit.mapper.AlertEventMapper;
import com.audit.mapper.IncidentMapper;
import com.audit.mapper.IncidentTimelineMapper;
import com.audit.mapper.SecurityRuleMapper;
import com.audit.query.IncidentQuery;
import com.audit.security.DataScopeHelper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

/**
 * 事件中心（Incident/Case）服务。
 *
 * <p>告警归并规则（R2）：新告警在 {@code audit.incident.merge-window-minutes} 时间窗内，
 * 若存在开放的（NEW/IN_PROGRESS）事件，且与告警「同实体（源IP/账号/资产任一相同）」、
 * 且「同规则族（告警类型）或同 ATT&CK 战术」，则归并到该事件；否则新建事件。</p>
 *
 * <p>状态机：NEW → IN_PROGRESS → CLOSED / FALSE_POSITIVE；CLOSED / FALSE_POSITIVE 可重新打开为 IN_PROGRESS；
 * CLOSED 可改判为 FALSE_POSITIVE。闭环/判误报必须填写备注，并同步推动关联告警状态。
 * 所有流转、责任人变更、人工备注与告警归并均写入不可变时间线。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class IncidentService {

    public static final String NEW = "NEW";
    public static final String IN_PROGRESS = "IN_PROGRESS";
    public static final String CLOSED = "CLOSED";
    public static final String FALSE_POSITIVE = "FALSE_POSITIVE";

    public static final Set<String> STATUSES = Set.of(NEW, IN_PROGRESS, CLOSED, FALSE_POSITIVE);

    /** 允许的状态流转（当前状态 -> 目标状态集合） */
    public static final Map<String, Set<String>> TRANSITIONS = Map.of(
            NEW, Set.of(IN_PROGRESS, CLOSED, FALSE_POSITIVE),
            IN_PROGRESS, Set.of(CLOSED, FALSE_POSITIVE),
            CLOSED, Set.of(IN_PROGRESS, FALSE_POSITIVE),
            FALSE_POSITIVE, Set.of(IN_PROGRESS));

    private static final String DEFAULT_SLA = "1:4,2:8,3:24,4:48,5:72";
    private static final DateTimeFormatter NO_DATE = DateTimeFormatter.ofPattern("yyyyMMdd");

    private final IncidentMapper incidentMapper;
    private final IncidentTimelineMapper timelineMapper;
    private final SecurityRuleMapper ruleMapper;
    private final AlertEventMapper alertEventMapper;
    private final DataScopeHelper dataScopeHelper;

    @Value("${audit.incident.enabled:true}")
    private boolean enabled;

    @Value("${audit.incident.merge-window-minutes:60}")
    private int mergeWindowMinutes;

    /** 各严重度 SLA 小时数，格式 "1:4,2:8,3:24,4:48,5:72" */
    @Value("${audit.incident.sla-hours:" + DEFAULT_SLA + "}")
    private String slaHours;

    // ==================== 归并 ====================

    /**
     * 告警驱动的归并与建单（由 AlertService 在告警落库后调用）。
     *
     * @return 归并/新建的事件；未启用时返回 null
     */
    public Incident onAlert(AlertEvent alert) {
        if (!enabled || alert == null || alert.getId() == null) {
            return null;
        }
        String ruleFamily = cut(alert.getAlertType(), 64);
        String tactic = resolveTactic(alert);
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime alertTime = alert.getEventTime() != null ? alert.getEventTime() : now;
        String sp = cut(alert.getSourceIp(), 64);
        String un = cut(alert.getUserName(), 64);
        String as = cut(alert.getAssetName(), 128);
        boolean hasEntity = sp != null || un != null || as != null;
        int sev = alert.getThreatLevel() != null && alert.getThreatLevel() >= 1 && alert.getThreatLevel() <= 5
                ? alert.getThreatLevel() : 3;
        int win = mergeWindowMinutes > 0 ? mergeWindowMinutes : 60;

        Incident candidate = incidentMapper.findMergeCandidate(
                sp, un, as, hasEntity, ruleFamily, tactic, now.minusMinutes(win));
        if (candidate != null) {
            incidentMapper.mergeAlert(candidate.getId(), sev, alertTime, ruleFamily, tactic, sp, un, as);
            linkAlert(alert.getId(), candidate.getId());
            addTimeline(candidate.getId(), IncidentTimeline.TYPE_ALERT, alert.getId(),
                    "告警归并：" + safeTitle(alert.getAlertTitle()) + "（威胁等级 " + sev + "）", "system");
            candidate.setAlertCount((candidate.getAlertCount() == null ? 0 : candidate.getAlertCount()) + 1);
            candidate.setSeverity(Math.max(candidate.getSeverity() == null ? 1 : candidate.getSeverity(), sev));
            if (candidate.getAttackTactic() == null && tactic != null) {
                candidate.setAttackTactic(tactic);
            }
            if (candidate.getRuleFamily() == null && ruleFamily != null) {
                candidate.setRuleFamily(ruleFamily);
            }
            if (candidate.getLastAlertTime() == null || alertTime.isAfter(candidate.getLastAlertTime())) {
                candidate.setLastAlertTime(alertTime);
            }
            return candidate;
        }

        Incident inc = new Incident();
        inc.setIncidentNo("INC-" + now.format(NO_DATE) + "-"
                + UUID.randomUUID().toString().replace("-", "").substring(0, 6).toUpperCase(Locale.ROOT));
        inc.setTitle(cut(safeTitle(alert.getAlertTitle()), 200));
        inc.setSeverity(sev);
        inc.setStatus(NEW);
        inc.setRuleFamily(ruleFamily);
        inc.setAttackTactic(tactic);
        inc.setSourceIp(sp);
        inc.setUserName(un);
        inc.setAssetName(as);
        inc.setAlertCount(1);
        inc.setFirstAlertTime(alertTime);
        inc.setLastAlertTime(alertTime);
        inc.setSlaDueTime(now.plusHours(slaHoursOf(sev)));
        inc.setDeleted(0L);
        incidentMapper.insert(inc);
        linkAlert(alert.getId(), inc.getId());
        addTimeline(inc.getId(), IncidentTimeline.TYPE_ALERT, alert.getId(),
                "事件创建并关联告警：" + safeTitle(alert.getAlertTitle()) + "（威胁等级 " + sev + "）", "system");
        log.info("事件创建: [{}] {} (severity={}, family={}, tactic={})", inc.getIncidentNo(), inc.getTitle(), sev, ruleFamily, tactic);
        return inc;
    }

    private String resolveTactic(AlertEvent alert) {
        if (alert.getRuleId() == null) return null;
        try {
            SecurityRule rule = ruleMapper.selectById(alert.getRuleId());
            return rule == null ? null : cut(rule.getAttackTactic(), 64);
        } catch (Exception e) {
            log.debug("读取规则 ATT&CK 战术失败 ruleId={}: {}", alert.getRuleId(), e.getMessage());
            return null;
        }
    }

    private void linkAlert(Long alertId, Long incidentId) {
        AlertEvent patch = new AlertEvent();
        patch.setId(alertId);
        patch.setIncidentId(incidentId);
        alertEventMapper.updateById(patch);
    }

    // ==================== 查询 ====================

    public PageResult<Incident> page(Map<String, Object> query, long page, long size) {
        Map<String, Object> qm = query == null ? Map.of() : query;
        IncidentQuery q = new IncidentQuery();
        q.scope = dataScopeHelper.current();
        q.keyword = cut(str(qm.get("keyword")), 128);
        String st = cut(str(qm.get("status")), 16);
        if (st != null) {
            if (!STATUSES.contains(st)) throw new IllegalArgumentException("status 仅允许 " + STATUSES);
            q.status = st;
        }
        q.severity = parseInt(qm.get("severity"));
        if (q.severity != null && (q.severity < 1 || q.severity > 5)) {
            throw new IllegalArgumentException("severity 仅允许 1-5");
        }
        q.assignee = cut(str(qm.get("assignee")), 64);
        q.attackTactic = cut(str(qm.get("attackTactic")), 64);
        q.offset = Math.max(0, (page - 1) * size);
        q.limit = size;
        long total = incidentMapper.countSearch(q);
        List<Incident> rows = total == 0 ? List.of() : incidentMapper.search(q);
        return PageResult.of(rows, total, page, size);
    }

    /** 事件详情：事件 + 时间线 + 关联告警（证据链） */
    public Map<String, Object> detail(Long id) {
        Incident inc = loadScoped(id);
        if (inc == null) return null;
        List<IncidentTimeline> timeline = timelineMapper.listByIncident(id);
        List<AlertEvent> alerts = alertEventMapper.selectByIncident(id);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("incident", inc);
        out.put("timeline", timeline == null ? List.of() : timeline);
        out.put("alerts", alerts == null ? List.of() : alerts);
        out.put("overdue", isOverdue(inc));
        return out;
    }

    public Map<String, Object> statistics(Integer days) {
        int d = days == null || days <= 0 ? 30 : Math.min(days, 365);
        IncidentQuery q = new IncidentQuery();
        q.scope = dataScopeHelper.current();
        q.from = LocalDateTime.now().minusDays(d);

        Map<String, Long> byStatus = new LinkedHashMap<>();
        for (String s : List.of(NEW, IN_PROGRESS, CLOSED, FALSE_POSITIVE)) {
            byStatus.put(s, 0L);
        }
        List<Map<String, Object>> statusRows = incidentMapper.countByStatus(q);
        if (statusRows != null) {
            for (Map<String, Object> r : statusRows) {
                Object k = r.get("status");
                if (k != null) byStatus.put(String.valueOf(k), num(r.get("cnt")));
            }
        }
        Map<String, Long> bySeverity = new LinkedHashMap<>();
        List<Map<String, Object>> sevRows = incidentMapper.countBySeverity(q);
        if (sevRows != null) {
            for (Map<String, Object> r : sevRows) {
                if (r.get("severity") != null) bySeverity.put(String.valueOf(r.get("severity")), num(r.get("cnt")));
            }
        }
        long open = byStatus.getOrDefault(NEW, 0L) + byStatus.getOrDefault(IN_PROGRESS, 0L);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("days", d);
        out.put("total", byStatus.values().stream().mapToLong(Long::longValue).sum());
        out.put("open", open);
        out.put("byStatus", byStatus);
        out.put("bySeverity", bySeverity);
        out.put("overdue", incidentMapper.countOverdue(q));
        Long mttr = incidentMapper.avgMttrSeconds(q);
        out.put("mttrSeconds", mttr == null ? 0L : mttr);
        return out;
    }

    // ==================== 流转 ====================

    /**
     * 状态流转（状态机校验 + 时间线 + 关联告警同步）。
     *
     * @return 更新后的事件；事件不存在/越权返回 null
     */
    public Incident changeStatus(Long id, String target, String operator, String remark) {
        if (target == null || !STATUSES.contains(target)) {
            throw new IllegalArgumentException("目标状态仅允许 " + STATUSES);
        }
        Incident inc = loadScoped(id);
        if (inc == null) return null;
        String current = inc.getStatus();
        if (target.equals(current)) {
            throw new IllegalArgumentException("事件已处于 " + target + " 状态");
        }
        Set<String> allowed = TRANSITIONS.getOrDefault(current, Set.of());
        if (!allowed.contains(target)) {
            throw new IllegalArgumentException("非法状态流转：" + current + " → " + target
                    + "（允许：" + allowed + "）");
        }
        String op = cut(operator, 64) == null ? "unknown" : cut(operator, 64);
        String note = cut(remark, 1000);
        LocalDateTime now = LocalDateTime.now();

        if (CLOSED.equals(target) || FALSE_POSITIVE.equals(target)) {
            if (note == null) {
                throw new IllegalArgumentException("闭环/判误报必须填写备注");
            }
            Incident upd = new Incident();
            upd.setId(id);
            upd.setStatus(target);
            upd.setCloseRemark(note);
            upd.setClosedBy(op);
            upd.setCloseTime(now);
            incidentMapper.updateById(upd);
            inc.setStatus(target);
            inc.setCloseRemark(note);
            inc.setClosedBy(op);
            inc.setCloseTime(now);
            // 同步关联告警：闭环=3 已闭环；判误报=2 已忽略并回写误报标记
            if (CLOSED.equals(target)) {
                alertEventMapper.updateStatusByIncident(id, 3, null, null);
            } else {
                alertEventMapper.updateStatusByIncident(id, 2, "FALSE_POSITIVE", op);
            }
        } else {
            // 重新打开（CLOSED/FALSE_POSITIVE → IN_PROGRESS）
            incidentMapper.clearCloseInfo(id, target);
            inc.setStatus(target);
            inc.setCloseRemark(null);
            inc.setClosedBy(null);
            inc.setCloseTime(null);
        }
        String content = "状态变更：" + current + " → " + target + (note == null ? "" : "，备注：" + note);
        addTimeline(id, IncidentTimeline.TYPE_STATUS, null, content, op);
        return inc;
    }

    /** 指派责任人 */
    public Incident assign(Long id, String assignee, String operator) {
        String who = cut(assignee, 64);
        if (who == null) {
            throw new IllegalArgumentException("责任人不能为空且不超过 64 字符");
        }
        Incident inc = loadScoped(id);
        if (inc == null) return null;
        String op = cut(operator, 64) == null ? "unknown" : cut(operator, 64);
        Incident upd = new Incident();
        upd.setId(id);
        upd.setAssignee(who);
        incidentMapper.updateById(upd);
        String old = inc.getAssignee();
        inc.setAssignee(who);
        addTimeline(id, IncidentTimeline.TYPE_ASSIGN, null,
                "责任人变更：" + (old == null || old.isBlank() ? "无" : old) + " → " + who, op);
        return inc;
    }

    /** 追加人工备注；事件不存在/越权返回 false */
    public boolean addNote(Long id, String content, String operator) {
        String note = cut(content, 1000);
        if (note == null) {
            throw new IllegalArgumentException("备注内容不能为空且不超过 1000 字符");
        }
        Incident inc = loadScoped(id);
        if (inc == null) {
            return false;
        }
        String op = cut(operator, 64) == null ? "unknown" : cut(operator, 64);
        addTimeline(id, IncidentTimeline.TYPE_NOTE, null, note, op);
        return true;
    }

    // ==================== 内部工具 ====================

    Incident loadScoped(Long id) {
        if (id == null) return null;
        IncidentQuery q = new IncidentQuery();
        q.id = id;
        q.scope = dataScopeHelper.current();
        return incidentMapper.searchByIdScoped(q);
    }

    private void addTimeline(Long incidentId, String type, Long refId, String content, String operator) {
        IncidentTimeline t = new IncidentTimeline();
        t.setIncidentId(incidentId);
        t.setItemType(type);
        t.setRefId(refId);
        t.setContent(cut(content, 1000));
        t.setOperator(operator);
        t.setCreateTime(LocalDateTime.now());
        timelineMapper.insert(t);
    }

    int slaHoursOf(int severity) {
        Map<Integer, Integer> m = parseSla(slaHours == null || slaHours.isBlank() ? DEFAULT_SLA : slaHours);
        return m.getOrDefault(severity, 24);
    }

    /** 解析 "1:4,2:8,..." 为 严重度→小时；非法片段忽略，非法值回退默认表 */
    static Map<Integer, Integer> parseSla(String spec) {
        Map<Integer, Integer> out = new HashMap<>();
        if (spec != null) {
            for (String part : spec.split(",")) {
                String[] kv = part.trim().split(":");
                if (kv.length != 2) continue;
                try {
                    int sev = Integer.parseInt(kv[0].trim());
                    int hours = Integer.parseInt(kv[1].trim());
                    if (sev >= 1 && sev <= 5 && hours > 0 && hours <= 24 * 30) {
                        out.put(sev, hours);
                    }
                } catch (NumberFormatException ignored) {
                    // 忽略非法片段
                }
            }
        }
        if (out.isEmpty()) {
            out.put(1, 4); out.put(2, 8); out.put(3, 24); out.put(4, 48); out.put(5, 72);
        }
        return out;
    }

    private static boolean isOverdue(Incident inc) {
        return inc.getSlaDueTime() != null
                && (NEW.equals(inc.getStatus()) || IN_PROGRESS.equals(inc.getStatus()))
                && inc.getSlaDueTime().isBefore(LocalDateTime.now());
    }

    private static String safeTitle(String t) {
        return t == null || t.isBlank() ? "未命名告警" : t;
    }

    private static String cut(String s, int max) {
        if (s == null) return null;
        String t = s.trim();
        if (t.isEmpty()) return null;
        return t.length() > max ? t.substring(0, max) : t;
    }

    private static String str(Object o) {
        return o == null ? null : String.valueOf(o);
    }

    private static Integer parseInt(Object o) {
        if (o == null) return null;
        String s = String.valueOf(o).trim();
        if (s.isEmpty()) return null;
        try { return Integer.valueOf(s); } catch (NumberFormatException e) { return null; }
    }

    private static long num(Object o) {
        return o instanceof Number n ? n.longValue() : 0L;
    }
}
