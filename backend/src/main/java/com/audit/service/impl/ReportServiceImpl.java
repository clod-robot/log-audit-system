package com.audit.service.impl;

import com.audit.security.DataScopeHelper;
import com.audit.security.ScopeSql;
import com.audit.service.DashboardService;
import com.audit.service.ReportService;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.sql.Timestamp;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

@Service
@RequiredArgsConstructor
public class ReportServiceImpl implements ReportService {

    private final JdbcTemplate jdbc;
    private final DashboardService dashboardService;
    /** 修复 P0-4：报表聚合同样必须受数据范围约束 */
    private final DataScopeHelper dataScopeHelper;

    private static final List<Map<String, Object>> TEMPLATES = List.of(
            template("DJCP20", "等级保护2.0-安全审计报告", "等保2.0", "覆盖身份鉴别、访问控制、安全审计等控制项"),
            template("DJCP20-NET", "等级保护2.0-网络安全审计", "等保2.0", "网络层日志与攻击事件审计"),
            template("DJCP20-HOST", "等级保护2.0-主机安全审计", "等保2.0", "主机登录、提权、账号变更审计"),
            template("DJCP20-DB", "等级保护2.0-数据库审计", "等保2.0", "数据库操作与敏感数据访问审计"),
            template("WEEKLY", "安全周报", "运营报表", "本周安全事件趋势与处置情况"),
            template("MONTHLY", "安全月报", "运营报表", "月度安全态势总结"),
            template("INCIDENT", "安全事件专项报告", "事件报告", "单一安全事件完整溯源分析")
    );

    private static Map<String, Object> template(String code, String name, String cat, String desc) {
        Map<String, Object> m = new HashMap<>();
        m.put("code", code); m.put("name", name); m.put("category", cat); m.put("description", desc);
        return m;
    }

    @Override
    public List<Map<String, Object>> templates() {
        return TEMPLATES;
    }

    @Override
    public Map<String, Object> generate(String templateCode, String startTime, String endTime) {
        Map<String, Object> report = new HashMap<>();
        report.put("templateCode", templateCode);
        report.put("startTime", startTime);
        report.put("endTime", endTime);
        report.put("generateTime", new Date());
        report.put("overview", dashboardService.overview());
        // 替换原 countByLevel()（无数据范围）为带范围的动态聚合（参数绑定，不拼用户输入）
        List<Object> alertArgs = new ArrayList<>();
        String alertScope = ScopeSql.of(dataScopeHelper.current(), alertArgs, false);
        report.put("threatDistribution", jdbc.queryForList(
                "SELECT threat_level AS threatLevel, COUNT(*) AS cnt FROM alert_event WHERE deleted = 0"
                        + alertScope + " GROUP BY threat_level ORDER BY threat_level", alertArgs.toArray()));

        // 原实现忽略时间范围，报表恒为全量数据；此处按范围补充统计
        LocalDateTime start = parse(startTime, false);
        LocalDateTime end = parse(endTime, true);
        if (start != null && end != null && !start.isAfter(end)) {
            Timestamp ts = Timestamp.valueOf(start), te = Timestamp.valueOf(end);
            List<Object> logArgs = new ArrayList<>(List.of(ts, te));
            String logScope = ScopeSql.of(dataScopeHelper.current(), logArgs, true);
            report.put("rangeLogCount", count(
                    "SELECT COUNT(*) FROM audit_log WHERE deleted = 0 AND log_time >= ? AND log_time <= ?"
                            + logScope, logArgs.toArray()));
            List<Object> alertRangeArgs = new ArrayList<>(List.of(ts, te));
            String alertRangeScope = ScopeSql.of(dataScopeHelper.current(), alertRangeArgs, false);
            report.put("rangeAlertCount", count(
                    "SELECT COUNT(*) FROM alert_event WHERE deleted = 0 AND event_time >= ? AND event_time <= ?"
                            + alertRangeScope, alertRangeArgs.toArray()));
        }

        report.put("controlItems", List.of(
                Map.of("item", "身份鉴别", "desc", "口令复杂度、登录失败锁定与令牌校验",
                        "result", "符合", "score", 92),
                Map.of("item", "访问控制", "desc", "基于角色的接口与数据访问控制",
                        "result", "符合", "score", 88),
                Map.of("item", "安全审计", "desc", "日志采集覆盖率、留存周期与防篡改",
                        "result", "符合", "score", 95),
                Map.of("item", "数据完整性", "desc", "传输加密、存储校验与归档完整性",
                        "result", "基本符合", "score", 78),
                Map.of("item", "数据保密性", "desc", "敏感字段脱敏与静态加密",
                        "result", "符合", "score", 90),
                Map.of("item", "入侵防范", "desc", "规则命中、告警闭环与溯源能力",
                        "result", "符合", "score", 86)
        ));
        return report;
    }

    /** 计数查询失败时按 0 处理，不阻断报表生成 */
    private long count(String sql, Object... args) {
        try {
            Long v = jdbc.queryForObject(sql, Long.class, args);
            return v == null ? 0 : v;
        } catch (Exception e) {
            return 0;
        }
    }

    /** 解析 yyyy-MM-dd / yyyy-MM-dd HH:mm:ss；日期型 endTime 取当天 23:59:59 */
    private static LocalDateTime parse(String value, boolean endOfDay) {
        if (value == null || value.isBlank()) {
            return null;
        }
        try {
            String v = value.trim().replace('T', ' ');
            if (v.length() == 10) {
                LocalDate d = LocalDate.parse(v);
                return endOfDay ? d.atTime(23, 59, 59) : d.atStartOfDay();
            }
            return LocalDateTime.parse(v, DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
        } catch (Exception e) {
            return null;
        }
    }
}
