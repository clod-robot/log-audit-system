package com.audit.report;

import com.audit.entity.ReportTemplate;
import com.audit.mapper.ReportTemplateMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

import java.util.*;

/**
 * 报表模板矩阵装载器：5 标准 × 12 类型 × 3 周期 × 6 范围 = 1080 个预置模板。
 * 全部模板共享统一的数据生成与 PDF/Word 导出链路，避免 1000+ 套重复代码。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class ReportTemplateLoader {

    private final ReportTemplateMapper templateMapper;

    private record S(String code, String name) {}
    private record T(String code, String name, String desc) {}
    private record P(String code, String name) {}
    private record Sc(String code, String name) {}

    static final List<S> STANDARDS = List.of(
            new S("DJCP20", "等保2.0"), new S("CYBERLAW", "网络安全法"),
            new S("SOX", "SOX"), new S("ISO27001", "ISO27001"), new S("GENERAL", "通用安全运营"));
    static final List<T> TYPES = List.of(
            new T("SITREP", "安全态势分析", "日志趋势、威胁等级与攻击类型态势"),
            new T("EVENT", "安全事件统计", "事件分类、来源、目标与处置情况统计"),
            new T("AUDIT", "合规审计", "合规标准控制项符合性与整改建议"),
            new T("RISK", "风险趋势", "风险分变化、高危事件与薄弱环节趋势"),
            new T("ACCOUNT", "账号行为分析", "登录时段、失败次数与异常账号行为"),
            new T("ASSET", "资产安全画像", "资产告警分布、脆弱性与防护状态"),
            new T("ALERT", "告警处置分析", "告警量、等级、响应时长与闭环率"),
            new T("ATTACK", "弱点攻击分析", "攻击类型、载荷特征与命中规则统计"),
            new T("ACCESS", "访问控制审计", "源/目的访问关系、越权与拒绝访问"),
            new T("OPS", "运维操作审计", "管理员操作、配置变更与关键指令审计"),
            new T("DATA", "数据访问审计", "敏感数据访问与外发行为审计"),
            new T("INCIDENT", "应急响应报告", "单一事件完整链路与处置复盘"));
    static final List<P> PERIODS = List.of(new P("DAY", "日报"), new P("WEEK", "周报"), new P("MONTH", "月报"));
    static final List<Sc> SCOPES = List.of(
            new Sc("ALL", "全网"), new Sc("ZONE", "按区域"), new Sc("SYSTEM", "按业务系统"),
            new Sc("ASSET", "按资产类型"), new Sc("VENDOR", "按厂商"));

    @EventListener(ApplicationReadyEvent.class)
    public void init() {
        try {
            loadIfEmpty();
        } catch (Exception e) {
            log.warn("报表模板装载失败: {}", e.getMessage());
        }
    }

    /** 幂等装载，返回新增数量 */
    public synchronized int loadIfEmpty() {
        Set<String> exists = new HashSet<>(templateMapper.selectAllCodes());
        int inserted = 0;
        for (S std : STANDARDS) {
            for (T type : TYPES) {
                for (P period : PERIODS) {
                    for (Sc scope : SCOPES) {
                        String code = "RPT-" + std.code() + "-" + type.code() + "-" + period.code() + "-" + scope.code();
                        if (exists.contains(code)) continue;
                        ReportTemplate t = new ReportTemplate();
                        t.setTemplateCode(code);
                        t.setTemplateName(std.name() + type.name() + period.name()
                                + ("ALL".equals(scope.code()) ? "" : "（" + scope.name() + "）"));
                        t.setStandardCode(std.code());
                        t.setReportType(type.name());
                        t.setPeriod(period.code());
                        t.setScope(scope.code());
                        t.setDescription(type.desc() + "；统计范围：" + scope.name()
                                + "；依据：" + std.name() + "；周期：" + period.name());
                        t.setEnabled(1);
                        t.setBuiltin(1);
                        templateMapper.insert(t);
                        inserted++;
                    }
                }
            }
        }
        log.info("报表模板装载完成：应生成 {} 个，本次新增 {} 个", STANDARDS.size() * TYPES.size() * PERIODS.size() * SCOPES.size(), inserted);
        return inserted;
    }
}
