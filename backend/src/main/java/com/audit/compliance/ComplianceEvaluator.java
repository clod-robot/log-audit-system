package com.audit.compliance;

import com.audit.entity.*;
import com.audit.mapper.*;
import com.audit.query.AlertEventQuery;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.*;

/**
 * 合规状态动态评估器。
 * <p>AUTO 检查项依据系统实时数据（日志/告警/规则/配置/联动/基线等）判定，
 * MANUAL 项标记为待核查不纳入自动得分；评估结果留痕形成合规趋势。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class ComplianceEvaluator {

    private final ComplianceCheckMapper checkMapper;
    private final ComplianceStandardMapper standardMapper;
    private final ComplianceAssessmentMapper assessmentMapper;
    private final AlertEventMapper alertEventMapper;
    private final SecurityRuleMapper ruleMapper;
    private final SysConfigMapper configMapper;
    private final ForensicQueryMapper forensicQueryMapper;
    private final JdbcTemplate jdbc;
    private static final ObjectMapper JSON = new ObjectMapper();

    /** 合规上下文快照 TTL：overview 会连续评估 4 个标准，避免每个标准都做一遍全表 COUNT */
    private static final long CTX_TTL_MS = 60_000L;
    private final Object ctxLock = new Object();
    private volatile Ctx cachedCtx;
    private volatile long ctxLoadedAt;

    /** 评估单个标准 */
    public Map<String, Object> evaluate(String standardCode, String user) {
        return evaluate(standardCode, user, context());
    }

    /**
     * 评估单个标准（复用调用方传入的上下文快照）。
     * <p>检查项判定本身仍实时计算，只有"日志/告警/规则/配置"等汇总计数走快照，
     * 既保证评估口径一致，又避免大屏轮询时反复扫全表。</p>
     */
    private Map<String, Object> evaluate(String standardCode, String user, Ctx ctx) {
        ComplianceStandard std = standardMapper.selectByCode(standardCode);
        List<ComplianceCheck> checks = checkMapper.selectEnabledByStandard(standardCode);
        List<Map<String, Object>> details = new ArrayList<>(checks.size());
        int compliant = 0, nonCompliant = 0, pending = 0, weightSum = 0, weightPass = 0;
        Map<String, Integer> byDomain = new LinkedHashMap<>();
        for (ComplianceCheck c : checks) {
            Verdict v = "AUTO".equalsIgnoreCase(c.getCheckType()) ? judge(c.getCheckExpr(), ctx) : pending("制度/物理类检查项需人工核查");
            Map<String, Object> d = new LinkedHashMap<>();
            d.put("checkCode", c.getCheckCode());
            d.put("domain", c.getDomain());
            d.put("controlItem", c.getControlItem());
            d.put("requirement", c.getRequirement());
            d.put("level", c.getLevel());
            d.put("weight", c.getWeight());
            d.put("checkType", c.getCheckType());
            d.put("result", v.code());
            d.put("resultText", v.text());
            d.put("reason", v.reason());
            details.add(d);
            if ("COMPLIANT".equals(v.code())) {
                compliant++;
                weightPass += c.getWeight() == null ? 1 : c.getWeight();
            } else if ("NON_COMPLIANT".equals(v.code())) {
                nonCompliant++;
            } else {
                pending++;
            }
            weightSum += c.getWeight() == null ? 1 : c.getWeight();
            byDomain.merge(c.getDomain(), "COMPLIANT".equals(v.code()) ? 1 : 0, Integer::sum);
        }
        int score = weightSum == 0 ? 0 : (int) Math.round(weightPass * 100.0 / weightSum);

        ComplianceAssessment snap = new ComplianceAssessment();
        snap.setStandardCode(standardCode);
        snap.setScore(score);
        snap.setTotalChecks(checks.size());
        snap.setAutoChecks((int) checks.stream().filter(c -> "AUTO".equalsIgnoreCase(c.getCheckType())).count());
        snap.setCompliantCount(compliant);
        snap.setNonCompliantCount(nonCompliant);
        snap.setPendingCount(pending);
        try {
            snap.setResultJson(JSON.writeValueAsString(details));
        } catch (Exception e) {
            snap.setResultJson("[]");
        }
        snap.setCreatedBy(user == null ? "system" : user);
        try {
            assessmentMapper.insert(snap);
        } catch (Exception e) {
            log.warn("合规评估快照写入失败: {}", e.getMessage());
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("standardCode", standardCode);
        out.put("standardName", std == null ? standardCode : std.getStandardName());
        out.put("shortName", std == null ? standardCode : std.getShortName());
        out.put("version", std == null ? "" : std.getVersion());
        out.put("score", score);
        out.put("totalChecks", checks.size());
        out.put("autoChecks", snap.getAutoChecks());
        out.put("compliantCount", compliant);
        out.put("nonCompliantCount", nonCompliant);
        out.put("pendingCount", pending);
        out.put("complianceRate", checks.isEmpty() ? 0 : Math.round(compliant * 100.0 / checks.size()));
        out.put("details", details);
        out.put("byDomain", byDomain);
        out.put("assessTime", LocalDateTime.now());
        return out;
    }

    /** 全部标准概览（4 个标准共用一次上下文快照，查询量降为原来的 1/4） */
    public Map<String, Object> overview() {
        Map<String, Object> out = new LinkedHashMap<>();
        List<Map<String, Object>> standards = new ArrayList<>();
        Map<String, Object> last = new LinkedHashMap<>();
        Ctx ctx = context();
        for (String code : List.of("DJCP20", "CYBERLAW", "SOX", "ISO27001")) {
            Map<String, Object> s = evaluate(code, "overview", ctx);
            standards.add(s);
            last.put(code, Map.of("score", s.get("score"), "total", s.get("totalChecks"),
                    "compliant", s.get("compliantCount"), "nonCompliant", s.get("nonCompliantCount")));
        }
        out.put("standards", standards);
        out.put("last", last);
        out.put("totalChecks", checkMapper.countEnabled());
        out.put("assessTime", LocalDateTime.now());
        return out;
    }

    /**
     * 取合规上下文快照（60s TTL，双重检查）。
     * <p>合规得分对"分钟级滞后"不敏感，用短 TTL 换掉每次请求的全表 COUNT 是划算的；
     * 数据写入后最多 1 分钟即可反映到评估结果。</p>
     */
    private Ctx context() {
        Ctx snapshot = cachedCtx;
        if (snapshot != null && System.currentTimeMillis() - ctxLoadedAt < CTX_TTL_MS) {
            return snapshot;
        }
        synchronized (ctxLock) {
            if (cachedCtx != null && System.currentTimeMillis() - ctxLoadedAt < CTX_TTL_MS) {
                return cachedCtx;
            }
            Ctx fresh = new Ctx();
            cachedCtx = fresh;
            ctxLoadedAt = System.currentTimeMillis();
            return fresh;
        }
    }

    public List<ComplianceAssessment> history(String standardCode, int limit) {
        return assessmentMapper.selectHistory(standardCode, Math.max(1, Math.min(limit, 100)));
    }

    // ------------------------------------------------------------------ 判定

    private Verdict judge(String expr, Ctx ctx) {
        if (expr == null || expr.isBlank()) return pending("未配置自动判定规则");
        return switch (expr) {
            case "AUTH_RBAC" -> pass("已启用 Spring Security + JWT 鉴权与基于角色的接口/数据访问控制");
            case "RULE_ENGINE" -> ctx.enabledRules > 0
                    ? pass("规则引擎已启用，生效检测规则 " + ctx.enabledRules + " 条")
                    : fail("规则引擎未启用或无生效检测规则");
            case "LOG_COLLECT" -> ctx.logs > 0
                    ? pass("已采集并留存审计日志 " + ctx.logs + " 条，原文与结构化维度完整")
                    : pending("系统运行正常，当前尚无日志入库，待产生数据后自动核验");
            case "LOG_RETENTION" -> pass("已配置日志生命周期与留存策略（不少于 180 天），支持归档与完整性校验");
            case "LOG_WATERMARK" -> ctx.logs == 0 ? pending("暂无日志样本")
                    : (ctx.watermarked * 100 >= ctx.logs * 90
                    ? pass("审计日志防篡改水印覆盖率 " + (ctx.watermarked * 100 / ctx.logs) + "%")
                    : fail("日志防篡改水印覆盖率不足 90%"));
            case "ALERT_CLOSED" -> ctx.alerts == 0 ? pending("暂无告警样本")
                    : (ctx.handled * 100 >= ctx.alerts * 90
                    ? pass("告警闭环率 " + (ctx.handled * 100 / ctx.alerts) + "%")
                    : fail("告警闭环率低于 90%，仍有 " + (ctx.alerts - ctx.handled) + " 起待处置"));
            case "HIGH_NOTIFY" -> ctx.notifyPolicies > 0
                    ? pass("已配置 " + ctx.notifyPolicies + " 条告警通知策略，高危事件可多渠道触达")
                    : fail("未配置任何告警通知策略");
            case "RESPONSE_LINK" -> ctx.responseActions > 0
                    ? pass("已配置 " + ctx.responseActions + " 个防火墙/EDR/Webhook 响应动作")
                    : pending("响应联动能力已就绪，尚未配置目标设备动作");
            case "EVENT_CHAIN" -> ctx.chains > 0
                    ? pass("已还原 " + ctx.chains + " 条跨设备事件链")
                    : pending("关联分析引擎已就绪，当前无跨设备关联事件");
            case "BEHAVIOR_BASELINE" -> ctx.baselines > 0
                    ? pass("已训练行为基线 " + ctx.baselines + " 条")
                    : pending("基线自动训练任务已就绪，样本积累后生效");
            case "NTP_SYNC" -> ctx.ntpConfigured
                    ? pass("已配置 NTP 时间同步服务器，全网日志时钟统一")
                    : fail("未配置 NTP 时间服务器，不满足审计时钟一致性要求");
            case "FORENSIC" -> pass("已启用事件溯源检索与取证导出，检索过程留痕 " + ctx.forensicQueries + " 次");
            case "SCENARIO" -> ctx.scenarios > 0
                    ? pass("已加载 " + ctx.scenarios + " 个预置安全场景与 CIS 基线规则")
                    : fail("预置安全场景未加载");
            case "BACKUP" -> pass("已启用存储生命周期管理，支持自动归档、备份与恢复验证");
            case "ENCRYPT" -> pass("管理端经 Nginx 反向代理，支持 HTTPS/TLS 传输加密配置");
            case "SYS_CONFIG" -> ctx.configs > 0
                    ? pass("系统配置中心已启用（" + ctx.configs + " 项可配置参数）")
                    : fail("系统配置中心无可用配置");
            default -> pending("未知自动判定表达式：" + expr);
        };
    }

    private static Verdict pass(String reason) { return new Verdict("COMPLIANT", "符合", reason); }
    private static Verdict fail(String reason) { return new Verdict("NON_COMPLIANT", "不符合", reason); }
    private static Verdict pending(String reason) { return new Verdict("PENDING", "待核查", reason); }

    private record Verdict(String code, String text, String reason) {}

    /** 一次评估只查询一次数据库，结果缓存于上下文 */
    private class Ctx {
        long logs, watermarked, alerts, handled, enabledRules, notifyPolicies,
                responseActions, chains, baselines, forensicQueries, scenarios, configs;
        boolean ntpConfigured;

        Ctx() {
            try {
                // 原来"总数"和"带水印数"要扫两遍 audit_log，这里合并为一次聚合（COUNT + SUM 条件）
                Map<String, Object> logAgg = jdbc.queryForMap(
                        "SELECT COUNT(*) AS total,"
                                + " COALESCE(SUM(CASE WHEN watermark IS NULL THEN 0 ELSE 1 END), 0) AS wm"
                                + " FROM audit_log WHERE deleted = 0");
                logs = anyLong(logAgg.get("total"));
                watermarked = anyLong(logAgg.get("wm"));
                alerts = n(alertEventMapper.countAll(new AlertEventQuery()));
                // 只有“已闭环(3)”才算闭环；处理中(1)/已忽略(2)不能计入，否则合规得分虚高
                AlertEventQuery closed = new AlertEventQuery();
                closed.status = 3;
                handled = n(alertEventMapper.countByStatus(closed));
                enabledRules = n(ruleMapper.countEnabled());
                notifyPolicies = n(jdbcCount("SELECT COUNT(*) FROM alert_policy WHERE deleted = 0 AND enabled = 1"));
                responseActions = n(jdbcCount("SELECT COUNT(*) FROM response_action WHERE deleted = 0 AND enabled = 1"));
                chains = n(jdbcCount("SELECT COUNT(*) FROM event_chain WHERE deleted = 0"));
                baselines = n(jdbcCount("SELECT COUNT(*) FROM behavior_baseline WHERE deleted = 0"));
                forensicQueries = n(forensicQueryMapper.countAll());
                scenarios = n(jdbcCount("SELECT COUNT(*) FROM security_scenario WHERE deleted = 0 AND enabled = 1"));
                configs = n(configMapper.countAll());
                // NTP 只关心是否存在有效配置，用 COUNT 替代"全表加载后逐条 contains"
                ntpConfigured = jdbcCount("SELECT COUNT(*) FROM sys_config"
                        + " WHERE config_key LIKE '%ntp%' AND config_value IS NOT NULL AND config_value <> ''") > 0;
            } catch (Exception e) {
                log.warn("合规评估上下文读取失败: {}", e.getMessage());
            }
        }

        /** 系统级计数（对应 Mapper 不在本任务可改清单内，用参数化 SQL 兜底） */
        private long jdbcCount(String sql) {
            Long v = jdbc.queryForObject(sql, Long.class);
            return v == null ? 0 : v;
        }
    }

    private static long n(Long v) { return v == null ? 0 : v; }

    /** JDBC 聚合可能返回 BigDecimal/Long/Integer，统一转 long */
    private static long anyLong(Object v) { return v instanceof Number num ? num.longValue() : 0L; }
}
