package com.audit.analyze.scenario;

import com.audit.entity.SecurityScenario;
import com.audit.mapper.SecurityScenarioMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * 预置安全场景加载器
 * <p>
 * 内置【非法访问 / 可疑入侵 / 病毒爆发 / 设备异常 / 弱点攻击】5 大类 55 个安全分析场景，
 * 每个场景映射到内置关联规则（BUILTIN-XXX / OPS-XXX），开箱即用。
 * 场景启停会联动切换映射规则的启用状态（共享规则以最后一次操作为准）。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class ScenarioLoader {

    private final SecurityScenarioMapper scenarioMapper;

    private record Sc(String code, String name, String category, String desc, String chain, String rules) {
        /** 支持直接传内置规则编号数组 */
        Sc(String code, String name, String category, String desc, String chain, int[] rules) {
            this(code, name, category, desc, chain, codes(rules));
        }
    }

    private static String codes(int[] rules) {
        if (rules == null) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < rules.length; i++) {
            if (i > 0) sb.append(',');
            sb.append(String.format("BUILTIN-%03d", rules[i]));
        }
        return sb.toString();
    }

    private static String ops(int... ids) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < ids.length; i++) {
            if (i > 0) sb.append(',');
            sb.append(String.format("OPS-%03d", ids[i]));
        }
        return sb.toString();
    }

    private static String mix(int[] rules, int... opsIds) {
        String s = codes(rules);
        String o = ops(opsIds);
        return s.isBlank() ? o : s + "," + o;
    }

    private static final List<Sc> SCENARIOS = List.of(
            // ================= 非法访问（11） =================
            new Sc("SC-ILLEGAL-01", "暴力破解非法接入", "非法访问", "SSH/RDP/数据库等多协议口令爆破尝试接入系统",
                    "扫描探测 → 口令爆破 → 认证失败告警 → (成功则转入可疑入侵)", new int[]{1,2,3,4,5,10,11,12,14}),
            new Sc("SC-ILLEGAL-02", "非工作时间违规登录", "非法访问", "在非授权时段（深夜/凌晨）发生的账号登录与操作",
                    "非工作时间登录告警 → 敏感操作串联", new int[]{43,151}),
            new Sc("SC-ILLEGAL-03", "匿名访问与匿名共享", "非法访问", "匿名/免认证方式访问系统资源或共享目录",
                    "匿名访问告警 → 敏感目录操作", new int[]{162,179}),
            new Sc("SC-ILLEGAL-04", "越权访问敏感资源", "非法访问", "低权限账号访问未授权 API/数据/功能模块",
                    "越权访问告警(IDOR/forbidden bypass) → 敏感数据接触", new int[]{48,118}),
            new Sc("SC-ILLEGAL-05", "未授权数据库操作", "非法访问", "未授权账号执行数据库连接、建用户、改权限",
                    "数据库连接爆破/建用户/权限变更 → 数据接触", new int[]{146,147,154}),
            new Sc("SC-ILLEGAL-06", "影子账号后门", "非法访问", "私自创建隐藏账号/后门账号以维持非法访问能力",
                    "useradd/net user 建号告警 → 隐藏账号活动", new int[]{46}),
            new Sc("SC-ILLEGAL-07", "异地与多IP异常登录", "非法访问", "账号在异地或多源IP同时登录，疑似账号被盗用",
                    "异地登录 → 多IP同账号 → 管理员异地登录", new int[]{41,44,56}),
            new Sc("SC-ILLEGAL-08", "绕过堡垒机直连", "非法访问", "运维人员绕过堡垒机审计直连目标设备",
                    "堡垒机爆破/绕行告警 → 直连会话", new int[]{8}),
            new Sc("SC-ILLEGAL-09", "共享与休眠账号滥用", "非法访问", "共享账号多人使用或长期休眠账号突然激活",
                    "共享账号使用 → 休眠账号激活", new int[]{49,50}),
            new Sc("SC-ILLEGAL-10", "会话劫持与身份伪装", "非法访问", "会话令牌被劫持或身份被伪装冒用",
                    "会话劫持/固定 → Token 泄露 → 身份伪装", new int[]{54,55,57}),
            new Sc("SC-ILLEGAL-11", "爆破成功突破", "非法访问", "连续认证失败后最终登录成功，口令爆破突破特征",
                    "多次失败 → 最终成功（强关联特征）", new int[]{53,60}),

            // ================= 可疑入侵（11） =================
            new Sc("SC-INTRUSION-01", "WebShell 植入控制", "可疑入侵", "上传 WebShell 获取 Web 控制权限",
                    "文件上传攻击 → WebShell 落地 → web 级命令执行", new int[]{75,105}),
            new Sc("SC-INTRUSION-02", "反弹 Shell 远控", "可疑入侵", "建立反向连接获取交互式 Shell",
                    "漏洞利用 → 反弹Shell(bash -i/nc -e/dev/tcp)", new int[]{76}),
            new Sc("SC-INTRUSION-03", "本地权限提升", "可疑入侵", "利用 SUID/内核漏洞/容器逃逸等方式提权",
                    "获得低权会话 → SUID/内核漏洞/容器逃逸 → root 权限", new int[]{61,62,63,64,65,66}),
            new Sc("SC-INTRUSION-04", "凭据窃取与横向", "可疑入侵", "转储凭据、Pass-the-Hash、读取 SAM",
                    "凭据转储(mimikatz/lsass) → PTH → 横向认证", new int[]{70,78,79}),
            new Sc("SC-INTRUSION-05", "黄金票据攻击", "可疑入侵", "窃取 krbtgt 制造域内任意票据",
                    "krbtgt 访问 → Golden Ticket 伪造", new int[]{71}),
            new Sc("SC-INTRUSION-06", "高危漏洞武器化利用", "可疑入侵", "log4j/Shiro/Struts2/Fastjson 等高危漏洞利用",
                    "payload 注入 → RCE → 后续持久化", new int[]{109,110,181,182,183,184,185}),
            new Sc("SC-INTRUSION-07", "扫描与探测侦察", "可疑入侵", "端口扫描/目录爆破/指纹识别等侦察行为",
                    "端口扫描 → 目录扫描 → 恶意 UA 识别", new int[]{112,113,119}),
            new Sc("SC-INTRUSION-08", "日志清除反取证", "可疑入侵", "入侵后清除审计日志掩盖痕迹",
                    "wevtutil cl / rm auth.log / 日志清除", new int[]{59}),
            new Sc("SC-INTRUSION-09", "内网横向移动", "可疑入侵", "从边界突破后在内网横向扩散",
                    "SSH 密钥植入 → 内网 SMB/SCP 横向传输", new int[]{74,91}),
            new Sc("SC-INTRUSION-10", "无文件攻击", "可疑入侵", "PowerShell/WMIC 等内存中执行，无落地文件",
                    "powershell -enc / 无文件注入 / 内存马", new int[]{77,127,137}),
            new Sc("SC-INTRUSION-11", "持久化后门驻留", "可疑入侵", "计划任务/注册表 Run 键/启动项维持访问",
                    "植入计划任务 → 注册表 Run 键 → 启动项篡改", new int[]{67,69,130}),

            // ================= 病毒爆发（11） =================
            new Sc("SC-VIRUS-01", "勒索软件爆发", "病毒爆发", "勒索软件加密文件与横向投递",
                    "勒索行为特征 → 批量文件加密 → 扩散投递", new int[]{121}),
            new Sc("SC-VIRUS-02", "挖矿木马植入", "病毒爆发", "主机被植入挖矿程序消耗算力",
                    "矿池DNS/stratum 协议 → xmrig 进程特征", new int[]{21,122}),
            new Sc("SC-VIRUS-03", "蠕虫自我传播", "病毒爆发", "利用漏洞(如 ms17-010)在内网快速复制传播",
                    "漏洞利用 → 蠕虫复制 → 批量感染", new int[]{123}),
            new Sc("SC-VIRUS-04", "僵尸网络 C&C 通信", "病毒爆发", "主机与僵尸网络控制端建立心跳/指令信道",
                    "恶意域名 → 心跳beacon → C2 外联", new int[]{22,25,30,32}),
            new Sc("SC-VIRUS-05", "木马植入活动", "病毒爆发", "木马程序落地并建立持久控制",
                    "木马安装 → 后门建立 → 远控上线", new int[]{124}),
            new Sc("SC-VIRUS-06", "恶意宏传播", "病毒爆发", "办公文档携带恶意宏自动执行",
                    "钓鱼文档 → 宏自动执行 → PowerShell 载荷", new int[]{126,137}),
            new Sc("SC-VIRUS-07", "进程注入逃逸", "病毒爆发", "恶意代码注入合法进程隐藏执行",
                    "VirtualAllocEx/WriteProcessMemory 注入", new int[]{128}),
            new Sc("SC-VIRUS-08", "Rootkit 与隐藏进程", "病毒爆发", "内核级 Rootkit 隐藏进程与驱动",
                    "未签名驱动加载 → 进程隐藏 → ps 缺失", new int[]{80,131}),
            new Sc("SC-VIRUS-09", "DNS 隧道外联", "病毒爆发", "利用 DNS 协议隧道窃取数据或传递指令",
                    "DNS 隧道(dnscat/iodine) → base64 外带", new int[]{23,95}),
            new Sc("SC-VIRUS-10", "水洞攻击", "病毒爆发", "被信任网站被植入漏洞利用代码",
                    "exploit kit / watering hole 特征", new int[]{39}),
            new Sc("SC-VIRUS-11", "远控软件违规外联", "病毒爆发", "TeamViewer/向日葵等远控外联行为",
                    "远控进程 → 外联建立 → 会话控制", new int[]{28}),

            // ================= 设备异常（11） =================
            new Sc("SC-DEVICE-01", "日志采集中断", "设备异常", "设备日志输出停止，可能宕机或被人为静默",
                    "日志中断告警 → 溯源最后事件", mix(null, new int[]{1})),
            new Sc("SC-DEVICE-02", "防火墙/防护失效", "设备异常", "防火墙或安全防护组件被关闭",
                    "防火墙关闭 → 暴露面扩大", new int[]{174}),
            new Sc("SC-DEVICE-03", "审计功能被关闭", "设备异常", "数据库/系统审计功能被人为关闭",
                    "noaudit/audit off → 审计盲区", new int[]{148,163}),
            new Sc("SC-DEVICE-04", "服务异常重启", "设备异常", "关键服务异常重启或崩溃",
                    "服务 failed/restart → 业务中断评估", mix(null, new int[]{2})),
            new Sc("SC-DEVICE-05", "系统资源耗尽", "设备异常", "磁盘/CPU/内存过载，进程 OOM",
                    "disk full → CPU 过载 → OOM killed", mix(null, new int[]{3,4,5})),
            new Sc("SC-DEVICE-06", "设备配置篡改", "设备异常", "设备配置被异常修改或回滚",
                    "config change/rollback → 变更审计", mix(null, new int[]{8})),
            new Sc("SC-DEVICE-07", "数据库复制异常", "设备异常", "主从复制中断/延迟，影响高可用",
                    "replication error → 主从变更(change master)", new int[]{158}),
            new Sc("SC-DEVICE-08", "证书过期失效", "设备异常", "SSL 证书过期导致服务不可信/不可用",
                    "证书过期告警 → 服务降级", new int[]{180}),
            new Sc("SC-DEVICE-09", "高危端口暴露", "设备异常", "23/445/3389/3306 等高危端口对外暴露",
                    "高危端口开放 → 公网暴露", new int[]{172,177}),
            new Sc("SC-DEVICE-10", "硬件与链路故障", "设备异常", "电源/风扇/RAID/链路等硬件故障",
                    "link down → 电源告警 → RAID degraded", mix(null, new int[]{12,13,14,19})),
            new Sc("SC-DEVICE-11", "时间失步与会话超限", "设备异常", "设备时间跳变影响日志时序，会话表超限",
                    "time drift → 会话数超限", mix(null, new int[]{9,16})),

            // ================= 弱点攻击（11） =================
            new Sc("SC-WEAK-01", "SQL 注入攻击", "弱点攻击", "Union/布尔/时间盲注等方式注入数据库",
                    "注入 payload → information_schema → 数据外带", new int[]{101,159}),
            new Sc("SC-WEAK-02", "XSS 跨站攻击", "弱点攻击", "反射/存储型 XSS 注入恶意脚本",
                    "script 注入 → 会话窃取", new int[]{102}),
            new Sc("SC-WEAK-03", "命令注入执行", "弱点攻击", "通过注入元字符执行系统命令",
                    ";cat /etc/passwd / |nc / `id`", new int[]{103}),
            new Sc("SC-WEAK-04", "目录遍历读取", "弱点攻击", "../ 穿越读取任意文件",
                    "../ 穿越绕过 → /etc/passwd 或 win.ini", new int[]{104,186}),
            new Sc("SC-WEAK-05", "反序列化攻击", "弱点攻击", "Java 反序列化/Fastjson/Shiro 利用链",
                    "@type autoType / rememberMe / ysoserial", new int[]{108,182,183}),
            new Sc("SC-WEAK-06", "SSRF 服务端请求伪造", "弱点攻击", "利用服务端发起内网请求探测",
                    "169.254.169.254 → 内网探测", new int[]{106}),
            new Sc("SC-WEAK-07", "XXE 外部实体注入", "弱点攻击", "XML 外部实体读取文件或 SSRF",
                    "ENTITY SYSTEM file:// → 文件读取", new int[]{107,116}),
            new Sc("SC-WEAK-08", "任意文件上传", "弱点攻击", "上传脚本文件获取服务端执行能力",
                    "multipart 脚本上传 → WebShell 落地", new int[]{105}),
            new Sc("SC-WEAK-09", "弱口令与默认账号", "弱点攻击", "弱口令/默认口令/默认账号未修改",
                    "弱口令登录 → 默认账号 → 密码策略缺失", new int[]{52,171,161}),
            new Sc("SC-WEAK-10", "补丁缺失与漏洞暴露", "弱点攻击", "系统补丁长期缺失，已知漏洞暴露",
                    "补丁缺失 → 漏洞利用尝试", new int[]{173}),
            new Sc("SC-WEAK-11", "模板注入与请求走私", "弱点攻击", "SSTI 模板注入与 HTTP 请求走私",
                    "{{payload}} → RCE；TE-CL 走私", new int[]{117,190}));

    public void loadIfEmpty() {
        long count = scenarioMapper.countBuiltin();
        if (count > 0) {
            log.info("预置安全场景已存在，共 {} 个，跳过加载", count);
            return;
        }
        for (Sc s : SCENARIOS) {
            SecurityScenario sc = new SecurityScenario();
            sc.setScenarioCode(s.code());
            sc.setScenarioName(s.name());
            sc.setCategory(s.category());
            sc.setDescription(s.desc());
            sc.setAttackChain(s.chain());
            sc.setRuleCodes(s.rules() == null ? "" : s.rules());
            sc.setEnabled(1);
            sc.setBuiltin(1);
            scenarioMapper.insert(sc);
        }
        log.info("已加载预置安全场景 {} 个（5 大类）", SCENARIOS.size());
    }
}
