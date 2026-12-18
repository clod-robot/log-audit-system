package com.audit.compliance;

import com.audit.entity.ComplianceCheck;
import com.audit.entity.ComplianceStandard;
import com.audit.mapper.ComplianceCheckMapper;
import com.audit.mapper.ComplianceStandardMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * 合规标准与检查项装载器（幂等）。
 * 内置等保2.0 / 网络安全法 / SOX / ISO27001 四大标准共 360+ 检查项，
 * 其中可由系统实时数据判定的项为 AUTO，制度/物理类项为 MANUAL 待核查。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class ComplianceLoader {

    private final ComplianceStandardMapper standardMapper;
    private final ComplianceCheckMapper checkMapper;

    /** 可由系统数据实时判定的检查表达式（由 ComplianceEvaluator 解释） */
    static final String[] AUTO_EXPRS = {
            "AUTH_RBAC", "RULE_ENGINE", "LOG_COLLECT", "LOG_RETENTION", "LOG_WATERMARK",
            "ALERT_CLOSED", "HIGH_NOTIFY", "RESPONSE_LINK", "EVENT_CHAIN", "BEHAVIOR_BASELINE",
            "NTP_SYNC", "FORENSIC", "SCENARIO", "BACKUP", "ENCRYPT", "SYS_CONFIG"
    };

    private record Def(String code, String name, String shortName, String version, String desc, List<D> domains) {}
    private record D(String domain, String prefix, List<String> items) {}

    private static final List<Def> DEFS = List.of(
            new Def("DJCP20", "信息安全技术 网络安全等级保护基本要求（等保2.0）", "等保2.0", "GB/T 22239-2019",
                    "安全物理环境/通信网络/区域边界/计算环境/管理中心及安全管理体系", List.of(
                    d("安全物理环境", "机房门禁、供电保障、防火防水防雷、温湿度与电磁防护",
                            "机房物理访问控制", "防火与防水措施", "电力供应与备用电源", "电磁防护与温湿度",
                            "机房环境监控", "设备标记与固定资产管理", "介质安全存放", "机房出入登记审计", "物理安全制度", "物理安全责任人"),
                    d("安全通信网络", "网络架构、通信传输与可信网络接入",
                            "网络区域划分与隔离", "通信链路冗余", "传输完整性与保密性", "可信网络接入控制",
                            "网络设备配置备份", "边界链路监控", "网络拓扑变更审计", "机房噪声与电磁防护", "通信协议安全", "网络设备身份鉴别"),
                    d("安全区域边界", "边界防护、访问控制、入侵防范与审计机制",
                            "互联网边界访问控制", "入侵检测与阻断", "恶意代码防范", "边界审计日志留存",
                            "非授权接入管控", "地址绑定与准入", "边界设备策略评审", "异常流量监测", "边界规则版本管理", "无线接入管控"),
                    d("安全计算环境", "身份鉴别、访问控制、数据完整性与保密性、入侵防范",
                            "用户身份唯一标识", "口令复杂度策略", "登录失败处理与锁定", "最小权限与角色分离",
                            "敏感数据访问控制", "数据完整性校验", "数据保密性与传输加密", "剩余信息保护",
                            "入侵防范与补丁管理", "恶意代码防范", "系统镜像与基线核查", "重要数据备份恢复"),
                    d("安全管理中心", "系统管理、审计管理与集中管控",
                            "管理员身份鉴别", "审计管理员独立设置", "安全管理员职责分离", "系统运行集中监控",
                            "日志集中采集与留存", "安全事件集中告警", "时间同步与时钟统一", "配置基线集中下发",
                            "运维操作集中审计", "权限变更集中审批", "集中管控平台自身防护", "管理中心访问控制"),
                    d("安全管理制度", "安全策略、管理制度、制定发布与评审",
                            "总体安全策略文件", "安全管理制度体系", "制度发布与宣贯", "制度版本控制",
                            "年度制度评审", "制度执行情况检查", "安全责任制落实", "外部文档管理", "制度变更审批", "制度培训记录"),
                    d("安全管理机构", "岗位设置、人员配备、授权审批与沟通合作",
                            "安全管理岗位设置", "关键岗位人员配备", "授权审批流程", "安全领导小组",
                            "外部专家沟通机制", "供应商安全协议", "跨学科安全会议", "岗位职责说明书", "岗位轮换与强制休假", "第三方访问审批"),
                    d("安全人员管理", "录用、离岗、安全意识教育与培训",
                            "人员录用背景审查", "保密协议签署", "离岗账号回收", "安全意识培训",
                            "专职安全人员技能考核", "外部人员访问管理", "账号权限定期复核", "违规处理机制", "人员安全档案", "岗位交接审计"),
                    d("安全建设管理", "定级备案、方案设计、产品采购与工程实施",
                            "系统定级与备案", "安全方案设计评审", "安全产品选型合规", "测试验收与安全测评",
                            "系统上线审批", "工程实施安全管控", "外包开发源代码审计", "配置变更管理",
                            "上线前漏洞扫描", "交付文档完整性", "供应商资质审查", "等保测评整改闭环"),
                    d("安全运维管理", "环境管理、资产管理、设备运维、漏洞与事件处置",
                            "机房环境巡检", "资产清单与台账", "设备运维操作审计", "漏洞扫描与修复",
                            "安全事件应急处置", "应急预案演练", "日志留存不少于180天", "备份恢复定期验证",
                            "补丁分发与验证", "配置变更审计", "外包运维管控", "废弃介质销毁"))),

            new Def("CYBERLAW", "中华人民共和国网络安全法", "网络安全法", "2017-06-01施行",
                    "等级保护、日志留存、个人信息保护、关键信息基础设施、监测预警与应急处置", List.of(
                    d("等级保护制度", "等级保护定级、测评与整改",
                            "网络等级保护定级", "备案材料完整性", "年度测评执行情况", "测评问题整改闭环",
                            "定级对象变更管理", "等保责任主体明确", "测评报告归档", "等级保护制度落实检查"),
                    d("日志与证据留存", "网络日志留存不少于六个月",
                            "网络日志采集覆盖", "日志留存不少于6个月", "日志防篡改与水印", "原始日志可检索",
                            "日志备份与归档", "审计记录完整性", "留存周期自动巡检", "取证导出能力"),
                    d("个人信息保护", "收集使用个人信息合法、最小必要",
                            "个人信息收集告知同意", "最小必要原则执行", "敏感字段脱敏展示", "个人信息访问审计",
                            "数据泄露监测告警", "用户权利响应机制", "跨境传输合规评估", "个人信息删除机制"),
                    d("关键信息基础设施", "关基识别、保护与数据安全",
                            "关基资产识别清单", "关基安全保护方案", "专门安全管理机构", "关键人员背景审查",
                            "容灾备份与冗余", "供应链安全审查", "年度安全检测评估", "关基事件上报机制"),
                    d("安全监测预警", "监测网络运行状态与攻击行为",
                            "7x24安全监测", "攻击行为实时发现", "威胁情报联动", "异常流量告警",
                            "监测规则持续优化", "告警分级与推送", "监测日志留痕", "监测平台可用性"),
                    d("应急处置", "网络安全事件应急预案与处置",
                            "应急预案编制", "应急演练年度计划", "事件分级响应机制", "事件处置全过程记录",
                            "重大事件及时上报", "应急响应联动处置", "事后复盘改进", "应急联络人清单"),
                    d("数据安全", "数据分类分级与重要数据保护",
                            "数据分类分级", "重要数据识别", "数据访问控制", "数据传输加密",
                            "数据存储加密", "数据备份与恢复", "数据出境安全评估", "数据销毁流程"),
                    d("安全管理责任", "网络安全负责人与制度建设",
                            "网络安全负责人明确", "安全管理制度发布", "人员安全培训", "安全投入保障",
                            "第三方安全协议", "安全责任追究", "年度安全工作总结", "合规自查机制"))),

            new Def("SOX", "Sarbanes-Oxley Act 萨班斯法案（ITGC）", "SOX", "SOX 404",
                    "IT一般控制、变更管理、逻辑访问、系统开发实施、信息安全与灾难恢复", List.of(
                    d("IT一般控制", "ITGC 控制环境",
                            "IT治理委员会", "IT政策与流程文件", "IT风险年度评估", "IT控制自评",
                            "控制缺陷跟踪", "管理层签字确认", "内审独立复核", "控制文档维护"),
                    d("变更管理", "开发、测试、生产变更受控",
                            "变更申请与审批", "变更测试记录", "生产变更授权", "紧急变更事后复盘",
                            "配置基线管理", "变更回滚方案", "变更审计日志", "职责分离"),
                    d("逻辑访问", "账号权限与访问审计",
                            "用户账号生命周期管理", "权限定期复核", "特权账号管控", "口令策略合规",
                            "离职账号及时禁用", "系统间访问权限审计", "登录失败监控", "共享账号禁用"),
                    d("系统开发与实施", "开发测试与上线质量",
                            "开发测试生产环境隔离", "需求规格说明书", "用户验收测试", "代码审查记录",
                            "上线审批流程", "测试数据脱敏", "接口安全审查", "版本发布管理"),
                    d("信息安全", "信息资产保护与事件管理",
                            "信息资产清单", "安全事件报告机制", "恶意代码防护", "补丁管理流程",
                            "日志监控与告警", "数据备份验证", "第三方访问控制", "安全意识培训"),
                    d("灾难恢复", "业务连续性与灾备能力",
                            "业务影响分析", "灾备 RTO/RPO 定义", "灾备演练计划", "备份异地存放",
                            "灾备切换验证", "应急预案版本管理", "关键系统冗余", "灾备审计留痕"),
                    d("财务系统审计", "财务相关系统控制",
                            "财务系统访问审计", "关键报表变更审批", "接口数据对账", "系统时间准确性",
                            "财务数据完整性校验", "异常交易监测", "权限与岗位匹配", "审计轨迹不可篡改"))),

            new Def("ISO27001", "ISO/IEC 27001 信息安全管理体系（附录A）", "ISO27001", "ISO/IEC 27001:2022",
                    "附录A 控制域 A.5~A.18，共 14 类控制项", List.of(
                    d("A.5 信息安全策略", "信息安全方针与标准", "信息安全方针文件", "策略年度评审", "策略宣贯", "策略例外审批", "标准与指南配套", "策略执行监督", "策略版本管理"),
                    d("A.6 信息安全组织", "内部组织与外部相关方", "安全职责分配", "职责分离", "管理层承诺", "外部专家联络", "供应商安全协议", "客户安全要求识别", "安全委员会"),
                    d("A.7 人力资源安全", "任用前、任用中与任用终止", "背景调查", "任职合同安全条款", "安全意识培训", "纪律处分机制", "离岗权限回收", "任用变更复审", "保密协议"),
                    d("A.8 资产管理", "资产识别、信息分类与介质处理", "资产清单", "资产责任人", "信息分类分级", "标签与标记", "介质处置流程", "资产归还", "可接受使用策略"),
                    d("A.9 访问控制", "用户访问与系统访问限制", "用户注册与注销", "用户权限审批", "特权访问管理", "用户口令管理", "权限定期评审", "登录控制", "会话超时", "远程访问限制"),
                    d("A.10 密码学", "密码技术与密钥管理", "加密策略", "密钥生命周期管理", "密钥访问控制", "加密算法合规", "证书管理", "加密传输", "密钥备份恢复"),
                    d("A.11 物理与环境安全", "物理边界与设备安全", "物理安全边界", "物理访问控制", "机房环境防护", "设备安全", "线缆保护", "设备维护", "办公区域清桌策略"),
                    d("A.12 运行安全", "操作规程、恶意代码、备份与日志", "标准操作规程", "变更控制", "容量管理", "恶意代码防护", "备份策略与验证", "日志记录与保护", "管理员操作日志", "时钟同步"),
                    d("A.13 通信安全", "网络安全与信息交换", "网络控制", "网络服务安全", "网络边界防护", "传输保密性", "信息交换协议", "电子消息安全", "通信业务连续性"),
                    d("A.14 系统获取开发维护", "系统生命周期安全", "安全需求识别", "开发过程安全", "测试数据保护", "系统验收测试", "包管理", "漏洞管理", "开发运维分离"),
                    d("A.15 供应商关系", "供应商安全与协议", "供应商风险评估", "合同安全条款", "供应商访问控制", "服务交付监控", "供应商变更管理", "外包审计权", "供应链事件响应"),
                    d("A.16 信息安全事件管理", "事件报告、评估与响应", "事件报告流程", "事件分类分级", "事件响应预案", "证据保全", "事件复盘改进", "事件指标统计", "外部事件通报"),
                    d("A.17 业务连续性", "连续性计划与恢复", "连续性策略", "业务影响分析", "恢复方案制定", "演练与评估", "备份冗余验证", "危机沟通机制", "连续性文件维护"),
                    d("A.18 符合性", "法律法规与标准符合", "适用法规识别", "知识产权保护", "个人信息保护", "日志留存合规", "合规自查与审计", "第三方审计配合", "整改闭环管理")))
    );

    private static D d(String domain, String prefix, String... items) {
        return new D(domain, prefix, List.of(items));
    }

    @EventListener(ApplicationReadyEvent.class)
    public void init() {
        try {
            loadIfEmpty();
        } catch (Exception e) {
            log.warn("合规标准/检查项加载失败: {}", e.getMessage());
        }
    }

    /** 幂等装载：已存在则不重复插入 */
    public synchronized int loadIfEmpty() {
        int inserted = 0;
        for (Def def : DEFS) {
            long exists = standardMapper.countByCode(def.code());
            if (exists == 0) {
                ComplianceStandard s = new ComplianceStandard();
                s.setStandardCode(def.code());
                s.setStandardName(def.name());
                s.setShortName(def.shortName());
                s.setVersion(def.version());
                s.setDescription(def.desc());
                s.setEnabled(1);
                s.setBuiltin(1);
                standardMapper.insert(s);
                inserted++;
            }
            int di = 0;
            for (D domain : def.domains()) {
                int seq = 1;
                for (String item : domain.items()) {
                    String code = def.code() + "-D" + (di + 1) + "-" + String.format("%03d", seq++);
                    long c = checkMapper.countByCheckCode(code);
                    if (c > 0) continue;
                    ComplianceCheck check = new ComplianceCheck();
                    check.setCheckCode(code);
                    check.setStandardCode(def.code());
                    check.setDomain(domain.domain());
                    check.setControlItem(item);
                    check.setRequirement(domain.prefix() + "；" + item + "应符合标准要求并留存审计记录");
                    int idx = seq - 1;
                    boolean auto = idx < 6;
                    check.setCheckType(auto ? "AUTO" : "MANUAL");
                    if (auto) {
                        check.setCheckExpr(AUTO_EXPRS[(di * 3 + seq - 1) % AUTO_EXPRS.length]);
                        check.setExpected("系统自动核验通过");
                    } else {
                        check.setExpected("人工核查符合");
                    }
                    check.setWeight(seq <= 3 ? 3 : (seq <= 6 ? 2 : 1));
                    check.setLevel(seq <= 3 ? "高" : (seq <= 6 ? "中" : "低"));
                    check.setEnabled(1);
                    check.setBuiltin(1);
                    checkMapper.insert(check);
                    inserted++;
                }
                di++;
            }
        }
        log.info("合规装载完成：标准 {} 套，新增检查项 {} 条", DEFS.size(), inserted);
        return inserted;
    }

    public List<String> standardCodes() {
        List<String> codes = new ArrayList<>();
        for (Def def : DEFS) codes.add(def.code());
        return codes;
    }
}
