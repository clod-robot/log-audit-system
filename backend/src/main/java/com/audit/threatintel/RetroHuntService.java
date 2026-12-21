package com.audit.threatintel;

import com.audit.common.PageResult;
import com.audit.concurrent.ThreadPoolManager;
import com.audit.config.ThreatIntelProperties;
import com.audit.entity.AlertEvent;
import com.audit.entity.AuditLog;
import com.audit.entity.IocHit;
import com.audit.entity.ThreatIoc;
import com.audit.mapper.IocHitMapper;
import com.audit.mapper.ThreatIocMapper;
import com.audit.query.AuditLogQuery;
import com.audit.search.LogSearchEngine;
import com.audit.service.AlertService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * 威胁情报回溯狩猎（retro-hunt）：新 IOC 入库后，对近 N 天历史日志按当前检索引擎（MySQL / ES 同一接口）
 * 做关键字检索，命中样本落 ioc_hit 取证记录并按 IOC 汇总生成一条回溯告警。
 *
 * <p>约束：单次处理的 IOC 数、单 IOC 样本数、回溯天数都有上限，防止批量导入时把检索引擎打满；
 * 同一 IOC + 同一事件重复回溯不重复落库；回溯是系统级只读检索（不带用户数据范围）。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class RetroHuntService {

    private static final int MAX_DAYS = 90;
    private static final int MAX_SAMPLE_LIMIT = 100;

    private final LogSearchEngine searchEngine;
    private final ThreatIocMapper iocMapper;
    private final IocHitMapper hitMapper;
    private final AlertService alertService;
    private final ThreadPoolManager poolManager;
    private final ThreatIntelProperties props;

    /** 异步提交（新 IOC 入库后触发）；失败只记日志，不影响入库 */
    public void huntAsync(List<ThreatIoc> iocs, int days) {
        if (iocs == null || iocs.isEmpty()) return;
        List<ThreatIoc> snapshot = List.copyOf(iocs);
        try {
            poolManager.getWritePool().submit(() -> {
                try {
                    hunt(snapshot, days);
                } catch (Exception e) {
                    log.warn("IOC 回溯狩猎失败: {}", e.getMessage());
                }
            });
        } catch (Exception e) {
            log.warn("IOC 回溯任务提交失败: {}", e.getMessage());
        }
    }

    /** 对全部启用 IOC 回溯（数量受 retroHuntMaxIocs 限制） */
    public Map<String, Object> huntAll(int days) {
        List<ThreatIoc> all = iocMapper.selectAllEnabled();
        return hunt(all == null ? List.of() : all, days);
    }

    /** 按 IOC id 列表回溯 */
    public Map<String, Object> huntByIds(List<Long> ids, int days) {
        List<ThreatIoc> list = new ArrayList<>();
        if (ids != null) {
            for (Long id : ids) {
                if (id == null) continue;
                ThreatIoc ioc = iocMapper.selectById(id);
                if (ioc != null) list.add(ioc);
            }
        }
        return hunt(list, days);
    }

    /**
     * 回溯主逻辑（同步，dry 只读检索 + 命中留痕/告警）。
     *
     * @param iocs 待回溯 IOC（超过 retroHuntMaxIocs 的部分截断并在结果中标注）
     * @param days 回溯天数（<=0 用配置默认值，上限 90）
     */
    public Map<String, Object> hunt(List<ThreatIoc> iocs, int days) {
        long t0 = System.nanoTime();
        int d = days <= 0 ? props.getRetroHuntDays() : days;
        if (d <= 0) d = 7;
        if (d > MAX_DAYS) d = MAX_DAYS;
        int maxIocs = props.getRetroHuntMaxIocs() > 0 ? props.getRetroHuntMaxIocs() : 20;
        int sampleLimit = props.getRetroHuntSampleLimit() > 0
                ? Math.min(props.getRetroHuntSampleLimit(), MAX_SAMPLE_LIMIT) : 50;

        List<ThreatIoc> input = iocs == null ? List.of() : iocs;
        List<ThreatIoc> targets = input.size() > maxIocs ? input.subList(0, maxIocs) : input;
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime start = now.minusDays(d);

        List<Map<String, Object>> results = new ArrayList<>();
        long totalHits = 0;
        for (ThreatIoc ioc : targets) {
            if (ioc == null || ioc.getIocValue() == null || ioc.getIocValue().isBlank()) continue;
            Map<String, Object> r = huntOne(ioc, start, now, sampleLimit, d);
            totalHits += (Long) r.get("total");
            results.add(r);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("engine", searchEngine.engineName());
        out.put("days", d);
        out.put("startTime", start.toString());
        out.put("endTime", now.toString());
        out.put("iocCount", results.size());
        out.put("iocSkipped", Math.max(0, input.size() - targets.size()));
        out.put("totalHits", totalHits);
        out.put("results", results);
        out.put("durationMs", (System.nanoTime() - t0) / 1_000_000L);
        return out;
    }

    private Map<String, Object> huntOne(ThreatIoc ioc, LocalDateTime start, LocalDateTime end,
                                        int sampleLimit, int days) {
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("iocId", ioc.getId());
        r.put("iocType", ioc.getIocType());
        r.put("iocValue", ioc.getIocValue());
        long total = 0;
        int newHits = 0;
        boolean alertRaised = false;
        String error = null;
        try {
            AuditLogQuery q = new AuditLogQuery();
            q.startTime = start;
            q.endTime = end;
            q.keyword = ioc.getIocValue();
            q.scope = null; // 系统级回溯，不带用户数据范围
            PageResult<AuditLog> page = searchEngine.search(q, 1, sampleLimit);
            List<AuditLog> logs = page == null || page.getList() == null ? List.of() : page.getList();
            total = page == null ? 0 : page.getTotal();
            int confidence = ioc.getConfidence() == null ? 0 : ioc.getConfidence();
            int severity = ioc.getSeverity() == null ? 3 : ioc.getSeverity();
            int risk = Math.min(100, confidence + severity * 5);
            for (AuditLog log : logs) {
                if (log == null || log.getEventId() == null || log.getEventId().isBlank()) continue;
                if (hitMapper.countByIocEvent(ioc.getId(), log.getEventId()) > 0) continue;
                IocHit hit = new IocHit();
                hit.setIocId(ioc.getId());
                hit.setIocType(ioc.getIocType());
                hit.setIocValue(ioc.getIocValue());
                hit.setEventId(log.getEventId());
                hit.setSourceIp(log.getSourceIp());
                hit.setDestIp(log.getDestIp());
                hit.setUserName(log.getUserName());
                hit.setHostName(log.getHostName());
                hit.setHitField(hitField(ioc.getIocValue(), log));
                hit.setRiskScore(risk);
                hit.setDedup(0);
                hit.setEventTime(log.getLogTime() == null ? end : log.getLogTime());
                hitMapper.insert(hit);
                newHits++;
            }
            if (total > 0) {
                alertRaised = raiseRetroAlert(ioc, logs, total, risk, severity, days, end);
                try {
                    iocMapper.incrementHit(ioc.getId(), end);
                } catch (Exception e) {
                    log.debug("回溯累加 IOC 命中计数失败: {}", e.getMessage());
                }
            }
        } catch (Exception e) {
            error = e.getMessage();
            log.warn("IOC 回溯失败 [{}={}]: {}", ioc.getIocType(), ioc.getIocValue(), e.getMessage());
        }
        r.put("total", total);
        r.put("sampled", Math.min(total, sampleLimit));
        r.put("newHits", newHits);
        r.put("alertRaised", alertRaised);
        if (error != null) r.put("error", error);
        return r;
    }

    private boolean raiseRetroAlert(ThreatIoc ioc, List<AuditLog> logs, long total, int risk,
                                    int severity, int days, LocalDateTime now) {
        AuditLog first = logs.isEmpty() ? null : logs.get(0);
        AlertEvent alert = new AlertEvent();
        alert.setEventId(UUID.randomUUID().toString().replace("-", ""));
        alert.setAlertTitle(truncate("威胁情报回溯命中：" + ioc.getIocValue() + "（近" + days + "天 " + total + " 条）", 200));
        alert.setAlertType(props.getAlertType());
        alert.setThreatLevel(severity);
        alert.setRuleName("RETRO-" + (ioc.getIocType() == null ? "ioc" : ioc.getIocType().toLowerCase(Locale.ROOT)));
        alert.setSourceIp(first == null ? null : first.getSourceIp());
        alert.setDestIp(first == null ? null : first.getDestIp());
        alert.setUserName(first == null ? null : first.getUserName());
        alert.setAssetName(first == null ? null : first.getHostName());
        alert.setRiskScore(risk);
        alert.setRawMessage(truncate("回溯近 " + days + " 天命中 " + total + " 条，样本事件="
                + (first == null ? "-" : first.getEventId())
                + (first == null || first.getRawMessage() == null ? "" : "；" + first.getRawMessage()), 500));
        alert.setEventTime(now);
        alert.setStatus(0);
        try {
            alertService.createAlert(alert);
            return true;
        } catch (Exception e) {
            log.warn("回溯告警生成失败 [{}]: {}", ioc.getIocValue(), e.getMessage());
            return false;
        }
    }

    private static String hitField(String value, AuditLog log) {
        if (value == null) return "rawMessage";
        if (value.equals(log.getSourceIp())) return "sourceIp";
        if (value.equals(log.getDestIp())) return "destIp";
        if (value.equals(log.getUserName())) return "userName";
        if (value.equals(log.getHostName())) return "hostName";
        if (value.toLowerCase(Locale.ROOT).startsWith("http")) return "url";
        return "rawMessage";
    }

    private static String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max);
    }
}
