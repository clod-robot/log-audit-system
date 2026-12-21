package com.audit.rule;

import com.audit.entity.SecurityRule;
import com.audit.mapper.SecurityRuleMapper;
import com.audit.threatintel.AttackTactic;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * 内置关联分析规则加载器（≥200 条）
 * <p>
 * 覆盖：暴力破解、C&C 通信、账号异常、权限提升、数据外泄、恶意代码、
 * 网络攻击、合规基线、数据库审计、应用攻击 等 10 大类。
 * 首次启动写入 MySQL，后续不重复加载。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class BuiltinRuleLoader {

    private final SecurityRuleMapper ruleMapper;

    /** 规则模板：类别 -> {名称前缀, 类型, 威胁等级, 风险分, 正则, 时间窗, 阈值} */
    private record RuleTemplate(String category, String namePrefix, String type,
                                int level, int risk, String regex, int window, int threshold) {}

    private static final List<RuleTemplate> TEMPLATES = List.of(
            // ---- 暴力破解类（20条）----
            new RuleTemplate("暴力破解", "SSH登录暴力破解", "threshold", 4, 85, "(?i)fail.*password|authentication failure", 300, 10),
            new RuleTemplate("暴力破解", "RDP暴力破解", "threshold", 4, 85, "(?i)logon failure|failed login", 300, 10),
            new RuleTemplate("暴力破解", "MySQL密码爆破", "threshold", 4, 80, "(?i)access denied for user", 300, 8),
            new RuleTemplate("暴力破解", "Web后台爆破", "threshold", 3, 75, "(?i)login failed|invalid credentials", 300, 15),
            new RuleTemplate("暴力破解", "VPN认证爆破", "threshold", 4, 85, "(?i)vpn.*(fail|reject)", 300, 10),
            new RuleTemplate("暴力破解", "FTP爆破", "threshold", 3, 70, "(?i)ftp.*(530|login incorrect)", 300, 10),
            new RuleTemplate("暴力破解", "邮箱爆破", "threshold", 3, 70, "(?i)imap.*(authentication failed|login failed)", 300, 12),
            new RuleTemplate("暴力破解", "堡垒机爆破", "threshold", 4, 85, "(?i)bastion.*(fail|deny)", 300, 10),
            new RuleTemplate("暴力破解", "Tomcat爆破", "threshold", 3, 75, "(?i)manager.*(401|failed)", 300, 10),
            new RuleTemplate("暴力破解", "Redis未授权爆破", "threshold", 4, 90, "(?i)redis.*(auth fail|noauth)", 300, 8),
            new RuleTemplate("暴力破解", "Oracle爆破", "threshold", 4, 85, "(?i)ora-01017", 300, 8),
            new RuleTemplate("暴力破解", "SQL Server爆破", "threshold", 4, 85, "(?i)login failed for user", 300, 8),
            new RuleTemplate("暴力破解", "无线WPA爆破", "threshold", 3, 75, "(?i)wpa.*(handshake|fail)", 300, 10),
            new RuleTemplate("暴力破解", "Kerberos爆破", "threshold", 5, 95, "(?i)kerberos.*(pre-auth fail|krb5)", 300, 8),
            new RuleTemplate("暴力破解", "API接口爆破", "threshold", 3, 75, "(?i)api.*(401|403).*(brute|fail)", 300, 15),
            new RuleTemplate("暴力破解", "LDAP爆破", "threshold", 4, 80, "(?i)ldap.*(invalid credentials|49)", 300, 10),
            new RuleTemplate("暴力破解", "SMTP爆破", "threshold", 3, 70, "(?i)smtp.*(535|authentication failed)", 300, 10),
            new RuleTemplate("暴力破解", "域控爆破", "threshold", 5, 95, "(?i)dc.*(failure|lockout)", 300, 6),
            new RuleTemplate("暴力破解", "防火墙管理爆破", "threshold", 4, 85, "(?i)firewall.*admin.*fail", 300, 8),
            new RuleTemplate("暴力破解", "摄像头爆破", "threshold", 3, 70, "(?i)camera.*(login fail|unauthorized)", 300, 10),

            // ---- C&C通信类（20条）----
            // 矿池特征必须带协议前缀(stratum+tcp://)或知名矿池域名/xmrig 等强特征；
            // 禁止裸 stratum / 泛化 pool.*，否则会误报 NTP 的 "stratum changes" 与 "pool.ntp.org"
            new RuleTemplate("C&C通信", "矿池DNS查询", "aggregate", 5, 95,
                    "(?i)(stratum\\+(tcp|ssl)://|xmrig|minerd|coinhive|([a-z0-9-]+\\.)?(miningpool|xmrpool|btcpool|ethpool)|(xmr|btc|eth|ltc|zec|monero)[-_]?(pool|miner)|pool\\.(minexmr|supportxmr|f2pool|antpool|2miners|ethermine|nanopool))", 300, 20),
            new RuleTemplate("C&C通信", "恶意域名访问", "simple", 5, 95, "(?i)(evil|malware|c2|botnet)\\.(com|net|cn)", 0, 1),
            new RuleTemplate("C&C通信", "DNS隧道特征", "aggregate", 5, 95, "(?i)(dns tunnel|dnscat|iodine)", 300, 30),
            new RuleTemplate("C&C通信", "心跳包通信", "aggregate", 4, 88, "(?i)(heartbeat|beacon).*external", 300, 15),
            new RuleTemplate("C&C通信", "外联C2 IP", "simple", 5, 95, "(?i)(c2|command.and.control).*(\\d{1,3}\\.){3}", 0, 1),
            new RuleTemplate("C&C通信", "Tor出口访问", "simple", 4, 85, "(?i)(tor|onion|\\.onion)", 0, 1),
            new RuleTemplate("C&C通信", "代理翻墙工具", "simple", 4, 85, "(?i)(shadowsocks|v2ray|trojan|vmess)", 0, 1),
            new RuleTemplate("C&C通信", "远控软件外联", "simple", 5, 92, "(?i)(teamviewer|anydesk|向日葵|toDesk).*outbound", 0, 1),
            new RuleTemplate("C&C通信", "异常外联频率", "aggregate", 4, 88, ".*", 300, 50),
            new RuleTemplate("C&C通信", "DGA域名检测", "simple", 5, 95, "(?i)(dga|algorithm.generated).*domain", 0, 1),
            new RuleTemplate("C&C通信", "Fast Flux网络", "simple", 5, 95, "(?i)fast.?flux", 0, 1),
            new RuleTemplate("C&C通信", "IRC僵尸网络", "simple", 5, 92, "(?i)irc.*(join|privmsg).*bot", 0, 1),
            new RuleTemplate("C&C通信", "加密信道外传", "aggregate", 4, 85, "(?i)(tls|ssl).*unknown.*port", 300, 20),
            new RuleTemplate("C&C通信", "DHCP欺骗", "simple", 4, 85, "(?i)(rogue dhcp|dhcp spoof)", 0, 1),
            new RuleTemplate("C&C通信", "ARP投毒", "simple", 4, 88, "(?i)(arp poison|arp spoof|gratuitous arp)", 0, 1),
            new RuleTemplate("C&C通信", "DNS劫持", "simple", 5, 92, "(?i)(dns hijack|dns poison)", 0, 1),
            new RuleTemplate("C&C通信", "Botnet扫描", "aggregate", 4, 90, "(?i)(scan|syn flood).*multiple", 300, 25),
            new RuleTemplate("C&C通信", "暗网访问", "simple", 5, 98, "(?i)(darknet|暗网|tor network)", 0, 1),
            new RuleTemplate("C&C通信", "水洞攻击外联", "simple", 4, 88, "(?i)(watering hole|exploit kit)", 0, 1),
            new RuleTemplate("C&C通信", "异常长期连接", "simple", 3, 75, "(?i)(long connection|persistent connection)", 0, 1),

            // ---- 账号异常类（20条）----
            new RuleTemplate("账号异常", "异地登录", "correlation", 4, 88, "(?i)login.*(success|成功)", 180, 2),
            new RuleTemplate("账号异常", "陌生设备登录", "simple", 3, 75, "(?i)(new device|unknown device).*login", 0, 1),
            new RuleTemplate("账号异常", "非工作时间登录", "simple", 3, 70, "(?i)login.*(23:|00:|01:|02:|03:|04:|05:)", 0, 1),
            new RuleTemplate("账号异常", "管理员账号异地", "correlation", 5, 95, "(?i)(admin|root).*login", 300, 2),
            new RuleTemplate("账号异常", "账号锁定", "simple", 3, 75, "(?i)(account locked|账号锁定|locked out)", 0, 1),
            new RuleTemplate("账号异常", "影子账号创建", "simple", 5, 95, "(?i)(useradd|net user).*/(add)", 0, 1),
            new RuleTemplate("账号异常", "权限提升", "simple", 5, 95, "(?i)(sudo|runas|privilege escalation|whoami /priv)", 0, 1),
            new RuleTemplate("账号异常", "越权访问", "simple", 4, 88, "(?i)(unauthorized access|越权|forbidden bypass)", 0, 1),
            new RuleTemplate("账号异常", "共享账号使用", "aggregate", 3, 72, "(?i)login", 600, 5),
            new RuleTemplate("账号异常", "休眠账号激活", "simple", 4, 85, "(?i)(dormant|inactive).*(account|账号).*login", 0, 1),
            new RuleTemplate("账号异常", "批量账号枚举", "aggregate", 4, 88, "(?i)(user enumeration|账号枚举)", 300, 20),
            new RuleTemplate("账号异常", "弱口令登录", "simple", 3, 70, "(?i)(weak password|123456|password123)", 0, 1),
            new RuleTemplate("账号异常", "口令爆破成功", "correlation", 5, 98, "(?i)(?:.*?fail){3,}.*?success", 180, 3),
            new RuleTemplate("账号异常", "会话劫持", "simple", 5, 95, "(?i)(session hijack|session fixation)", 0, 1),
            new RuleTemplate("账号异常", "Token泄露", "simple", 5, 95, "(?i)(token leak|access token.*exposed)", 0, 1),
            new RuleTemplate("账号异常", "多IP同账号", "aggregate", 4, 85, "(?i)login.*success", 600, 4),
            new RuleTemplate("账号异常", " impersonation身份伪装", "simple", 5, 92, "(?i)(impersonat|spoof.*identity)", 0, 1),
            new RuleTemplate("账号异常", "口令策略修改", "simple", 4, 85, "(?i)(password policy.*(change|disable)|密码策略.*修改)", 0, 1),
            new RuleTemplate("账号异常", "审计日志清除", "simple", 5, 98, "(?i)(clear.*log|wevtutil cl|rm.*auth.log|日志清除)", 0, 1),
            new RuleTemplate("账号异常", "登录失败后成功", "correlation", 5, 95, "(?i)(failure|fail)", 120, 3),

            // ---- 权限提升类（20条）----
            new RuleTemplate("权限提升", "SUID提权", "simple", 5, 95, "(?i)(suid|chmod u\\+s)", 0, 1),
            new RuleTemplate("权限提升", "内核漏洞提权", "simple", 5, 98, "(?i)(dirty cow|cve-2016-5195|kernel exploit)", 0, 1),
            new RuleTemplate("权限提升", "Windows提权", "simple", 5, 95, "(?i)(whoami /groups|privilege::debug|meterpreter)", 0, 1),
            new RuleTemplate("权限提升", "数据库提权", "simple", 5, 95, "(?i)(xp_cmdshell|sysadmin|db_owner.*add)", 0, 1),
            new RuleTemplate("权限提升", "容器逃逸", "simple", 5, 98, "(?i)(container escape|docker.sock|privileged=true)", 0, 1),
            new RuleTemplate("权限提升", "sudoers篡改", "simple", 5, 95, "(?i)(visudo|/etc/sudoers.*(write|modify))", 0, 1),
            new RuleTemplate("权限提升", "计划任务植入", "simple", 5, 92, "(?i)(crontab -e|schtasks /create|at \\\\\\)", 0, 1),
            new RuleTemplate("权限提升", "服务权限修改", "simple", 4, 88, "(?i)(sc config|systemctl edit).*(binpath| ExecStart)", 0, 1),
            new RuleTemplate("权限提升", "注册表Run键", "simple", 5, 92, "(?i)(reg add.*\\\\Run|registry run key)", 0, 1),
            new RuleTemplate("权限提升", "Pass the Hash", "simple", 5, 95, "(?i)(pth|pass.the.hash|mimikatz)", 0, 1),
            new RuleTemplate("权限提升", "Golden Ticket", "simple", 5, 98, "(?i)(golden ticket|krbtgt)", 0, 1),
            new RuleTemplate("权限提升", "组策略修改", "simple", 4, 88, "(?i)(gpo.*(modify|change)|group policy.*update)", 0, 1),
            new RuleTemplate("权限提升", "ACL篡改", "simple", 4, 85, "(?i)(icacls|chmod 777|chown root)", 0, 1),
            new RuleTemplate("权限提升", "SSH密钥植入", "simple", 5, 95, "(?i)(authorized_keys.*(echo|write|append))", 0, 1),
            new RuleTemplate("权限提升", "WebShell上传", "simple", 5, 98, "(?i)(webshell|\\.jsp.*(eval|runtime)|\\.php.*eval\\()", 0, 1),
            new RuleTemplate("权限提升", "反弹Shell", "simple", 5, 98, "(?i)(bash -i|/dev/tcp/|nc -e|reverse shell)", 0, 1),
            new RuleTemplate("权限提升", "无文件攻击", "simple", 5, 95, "(?i)(fileless|powershell -enc|wmic process call create)", 0, 1),
            new RuleTemplate("权限提升", "凭据转储", "simple", 5, 98, "(?i)(mimikatz|lsass.*dump|procdump)", 0, 1),
            new RuleTemplate("权限提升", "SAM文件读取", "simple", 5, 95, "(?i)(reg save.*sam|\\\\system32\\\\config\\\\sam)", 0, 1),
            new RuleTemplate("权限提升", "Rootkit安装", "simple", 5, 98, "(?i)(rootkit|ldspreload|driver.*load.*unsigned)", 0, 1),

            // ---- 数据外泄类（20条）----
            new RuleTemplate("数据外泄", "数据库批量导出", "aggregate", 5, 95, "(?i)(mysqldump|select \\*.*into outfile|expdp)", 300, 5),
            new RuleTemplate("数据外泄", "敏感表访问", "simple", 4, 90, "(?i)(select.*(password|idcard|creditcard|薪资)|敏感表)", 0, 1),
            new RuleTemplate("数据外泄", "大文件外传", "simple", 4, 88, "(?i)(upload|put).*(large file|>[0-9]{3}MB)", 0, 1),
            new RuleTemplate("数据外泄", "U盘拷贝", "simple", 4, 85, "(?i)(usb.*(copy|storage)|removable disk)", 0, 1),
            new RuleTemplate("数据外泄", "邮件外发敏感数据", "simple", 4, 88, "(?i)(mail.*(attachment|附件).*(confidential|机密))", 0, 1),
            new RuleTemplate("数据外泄", "云盘上传", "simple", 3, 75, "(?i)(百度网盘|google drive|dropbox|onedrive).*upload", 0, 1),
            new RuleTemplate("数据外泄", "数据库脱敏 bypass", "simple", 5, 95, "(?i)(mask.*bypass|脱敏.*绕过)", 0, 1),
            new RuleTemplate("数据外泄", "API批量拉取", "aggregate", 4, 88, "(?i)(api.*list|getAll).*(page|limit)", 300, 50),
            new RuleTemplate("数据外泄", "日志清除外泄", "simple", 5, 95, "(?i)(delete.*log|truncate.*table.*log)", 0, 1),
            new RuleTemplate("数据外泄", "备份文件下载", "simple", 4, 90, "(?i)(\\.bak|\\.sql|\\.zip|\\.tar\\.gz).*download", 0, 1),
            new RuleTemplate("数据外泄", "内网横向传输", "aggregate", 4, 85, "(?i)(smb|ftp|scp).*(internal|内网)", 300, 20),
            new RuleTemplate("数据外泄", "剪贴板窃取", "simple", 5, 90, "(?i)(clipboard.*(read|steal))", 0, 1),
            new RuleTemplate("数据外泄", "截屏行为", "simple", 4, 85, "(?i)(screenshot|screencapture|截屏)", 0, 1),
            new RuleTemplate("数据外泄", "打印敏感文档", "simple", 3, 72, "(?i)(print.*(confidential|机密|secret))", 0, 1),
            new RuleTemplate("数据外泄", "DNS数据外带", "aggregate", 5, 95, "(?i)(dns.*(exfil|tunnel|base64))", 300, 30),
            new RuleTemplate("数据外泄", "ICMP隧道外传", "simple", 5, 95, "(?i)(icmp.*(tunnel|ptunnel|large payload))", 0, 1),
            new RuleTemplate("数据外泄", "HTTPS异常上传流量", "aggregate", 4, 88, "(?i)(https.*upload.*(anomal|abnormal))", 300, 20),
            new RuleTemplate("数据外泄", "测试环境数据访问", "simple", 3, 70, "(?i)(test.*(prod|production).*data)", 0, 1),
            new RuleTemplate("数据外泄", "越权导出报表", "simple", 4, 88, "(?i)(export.*report.*(unauthor|forbidden))", 0, 1),
            new RuleTemplate("数据外泄", "第三方共享账号外泄", "simple", 4, 85, "(?i)(shared.*account.*(external|third.party))", 0, 1),

            // ---- 网络攻击类（20条）----
            new RuleTemplate("网络攻击", "SQL注入", "simple", 5, 95, "(?i)(union select|or 1=1|' or '1'='1|sleep\\(|benchmark\\()", 0, 1),
            new RuleTemplate("网络攻击", "XSS攻击", "simple", 4, 85, "(?i)(<script|onerror=|javascript:|alert\\()", 0, 1),
            new RuleTemplate("网络攻击", "命令注入", "simple", 5, 95, "(?i)(;cat /etc/passwd|&&whoami|\\|nc |`id`)", 0, 1),
            new RuleTemplate("网络攻击", "目录遍历", "simple", 4, 88, "(?i)(\\.\\./\\.\\./|%2e%2e%2f)", 0, 1),
            new RuleTemplate("网络攻击", "文件上传攻击", "simple", 5, 95, "(?i)(multipart.*(php|jsp|asp)|file upload.*webshell)", 0, 1),
            new RuleTemplate("网络攻击", "SSRF攻击", "simple", 5, 92, "(?i)(ssrf|169\\.254\\.169\\.254|localhost.*(port|scan))", 0, 1),
            new RuleTemplate("网络攻击", "XXE攻击", "simple", 5, 92, "(?i)(<!entity|xxe.*(file|system))", 0, 1),
            new RuleTemplate("网络攻击", "反序列化攻击", "simple", 5, 95, "(?i)(deserializ|java.*(commonscollections|ysoserial)|\\rO0AB)", 0, 1),
            new RuleTemplate("网络攻击", "log4j漏洞利用", "simple", 5, 98, "(?i)(\\$\\{jndi:|log4shell|cve-2021-44228)", 0, 1),
            new RuleTemplate("网络攻击", "Spring4Shell", "simple", 5, 98, "(?i)(cve-2022-22965|class\\.module\\.classloader)", 0, 1),
            new RuleTemplate("网络攻击", "DDoS攻击", "aggregate", 5, 95, "(?i)(syn flood|udp flood|http flood|cc attack)", 60, 100),
            new RuleTemplate("网络攻击", "端口扫描", "aggregate", 4, 85, "(?i)(port scan|nmap|masscan)", 300, 30),
            new RuleTemplate("网络攻击", "暴力目录扫描", "aggregate", 3, 75, "(?i)(dirb|gobuster|ffuf|目录扫描)", 300, 40),
            new RuleTemplate("网络攻击", "中间人攻击", "simple", 5, 92, "(?i)(mitm|man.in.the.middle|arp poison)", 0, 1),
            new RuleTemplate("网络攻击", "CSRF攻击", "simple", 3, 75, "(?i)(csrf.*(token miss|cross.site))", 0, 1),
            new RuleTemplate("网络攻击", "XXE外部实体", "simple", 5, 92, "(?i)(SYSTEM \"file:|file:///etc/passwd)", 0, 1),
            new RuleTemplate("网络攻击", "模板注入SSTI", "simple", 5, 92, "(?i)(\\{\\{.*\\}\\}|\\$\\{.*\\}.*(jndi|runtime))", 0, 1),
            new RuleTemplate("网络攻击", "越权访问API", "simple", 4, 88, "(?i)(idor|insecure direct object)", 0, 1),
            new RuleTemplate("网络攻击", "恶意User-Agent", "simple", 3, 72, "(?i)(sqlmap|nikto|acunetix|awvs|nessus)", 0, 1),
            new RuleTemplate("网络攻击", "异常HTTP方法", "simple", 3, 72, "(?i)(method.*(PUT|DELETE|TRACE|OPTIONS).*unexpected)", 0, 1),

            // ---- 恶意代码类（20条）----
            new RuleTemplate("恶意代码", "勒索软件行为", "simple", 5, 98, "(?i)(ransomware|encrypt.*\\.locked|readme.* ransom|wannacry)", 0, 1),
            new RuleTemplate("恶意代码", "挖矿程序", "simple", 5, 95,
                    "(?i)(minerd|xmrig|coinhive|stratum\\+(tcp|ssl)://|cryptonight|ethash|equihash)", 0, 1),
            new RuleTemplate("恶意代码", "蠕虫传播", "aggregate", 5, 95, "(?i)(worm.*(spread|replicate)|ms17-010)", 300, 15),
            new RuleTemplate("恶意代码", "木马植入", "simple", 5, 95, "(?i)(trojan|backdoor.*(install|create))", 0, 1),
            new RuleTemplate("恶意代码", "病毒感染文件", "simple", 4, 90, "(?i)(virus.*(infect|detect)|malware.*detect)", 0, 1),
            new RuleTemplate("恶意代码", "恶意宏执行", "simple", 5, 92, "(?i)(macro.*(autoopen|powershell)|vba.*(shell|exec))", 0, 1),
            new RuleTemplate("恶意代码", "无文件恶意代码", "simple", 5, 95, "(?i)(fileless.*(injection|reflective))", 0, 1),
            new RuleTemplate("恶意代码", "进程注入", "simple", 5, 95, "(?i)(process inject|virtualallocex|writeprocessmemory)", 0, 1),
            new RuleTemplate("恶意代码", "DLL劫持", "simple", 5, 92, "(?i)(dll hijack|side loading)", 0, 1),
            new RuleTemplate("恶意代码", "启动项篡改", "simple", 4, 88, "(?i)(startup.*(modify|add)|run registry key.*write)", 0, 1),
            new RuleTemplate("恶意代码", "隐藏进程", "simple", 5, 92, "(?i)(hidden process|rootkit.*hide|ps -ef.*missing)", 0, 1),
            new RuleTemplate("恶意代码", "键盘记录器", "simple", 5, 95, "(?i)(keylogger|keyboard hook|GetAsyncKeyState)", 0, 1),
            new RuleTemplate("恶意代码", "恶意浏览器插件", "simple", 4, 85, "(?i)(malicious.*extension|chrome.*(hijack|inject))", 0, 1),
            new RuleTemplate("恶意代码", "移动介质病毒", "simple", 4, 85, "(?i)(autorun\\.inf|usb.*virus)", 0, 1),
            new RuleTemplate("恶意代码", "ADB恶意命令", "simple", 4, 85, "(?i)(adb.*(install|shell).*suspicious)", 0, 1),
            new RuleTemplate("恶意代码", "Linux恶意cron", "simple", 5, 92, "(?i)(crontab.*(curl|wget).*\\|sh)", 0, 1),
            new RuleTemplate("恶意代码", "PowerShell下载执行", "simple", 5, 95, "(?i)(powershell.*(iex|invoke-expression|downloadstring))", 0, 1),
            new RuleTemplate("恶意代码", "Certutil下载", "simple", 5, 92, "(?i)(certutil.*-urlcache.*-split)", 0, 1),
            new RuleTemplate("恶意代码", "Bitsadmin下载", "simple", 5, 92, "(?i)(bitsadmin.*(/transfer|/download))", 0, 1),
            new RuleTemplate("恶意代码", "脚本恶意执行", "simple", 4, 88, "(?i)(wscript|cscript|mshta).*(http|script)", 0, 1),

            // ---- 数据库审计类（20条）----
            new RuleTemplate("数据库审计", "DROP TABLE", "simple", 5, 98, "(?i)drop\\s+table", 0, 1),
            new RuleTemplate("数据库审计", "TRUNCATE TABLE", "simple", 4, 90, "(?i)truncate\\s+table", 0, 1),
            new RuleTemplate("数据库审计", "DELETE无WHERE", "simple", 4, 90, "(?i)delete\\s+from\\s+\\w+\\s*;", 0, 1),
            new RuleTemplate("数据库审计", "UPDATE无WHERE", "simple", 4, 90, "(?i)update\\s+\\w+\\s+set.*(?!where).*;", 0, 1),
            new RuleTemplate("数据库审计", "存储过程执行", "simple", 4, 85, "(?i)(exec|execute)\\s+(sp_|xp_)", 0, 1),
            new RuleTemplate("数据库审计", "用户权限变更", "simple", 5, 92, "(?i)(grant|revoke).*(all|dba|sysadmin)", 0, 1),
            new RuleTemplate("数据库审计", "创建数据库用户", "simple", 4, 85, "(?i)(create user|alter user)", 0, 1),
            new RuleTemplate("数据库审计", "审计功能关闭", "simple", 5, 98, "(?i)(noaudit|audit.*off|审计.*关闭)", 0, 1),
            new RuleTemplate("数据库审计", "敏感数据查询", "simple", 4, 90, "(?i)select.*(idcard|phone|password|card_no)", 0, 1),
            new RuleTemplate("数据库审计", "大批量删除", "aggregate", 5, 95, "(?i)delete\\s+from", 300, 20),
            // 必须是完整 SQL DML 语句（动词 + 表/SET/FROM 结构）+ 夜间时间，避免 "clock update" 等普通英文误报
            new RuleTemplate("数据库审计", "非业务时间操作", "simple", 3, 72,
                    "(?i)(23:|0[0-5]:[0-5]\\d).*\\b(delete\\s+from|update\\s+\\w+\\s+set|drop\\s+(table|database))\\b", 0, 1),
            new RuleTemplate("数据库审计", "DBA账号异地", "correlation", 5, 95, "(?i)(dba|sys|root).*(login|connect)", 300, 2),
            new RuleTemplate("数据库审计", "SQL命令执行OS", "simple", 5, 98, "(?i)(xp_cmdshell|sys\\.exe|utl_http)", 0, 1),
            new RuleTemplate("数据库审计", "数据库连接爆破", "threshold", 4, 88, "(?i)(failed login|access denied)", 300, 10),
            new RuleTemplate("数据库审计", "备份表创建", "simple", 3, 75, "(?i)create table.*(bak|backup|copy)", 0, 1),
            new RuleTemplate("数据库审计", "视图定义修改", "simple", 4, 85, "(?i)alter.*view", 0, 1),
            new RuleTemplate("数据库审计", "事务异常回滚", "simple", 3, 70, "(?i)(rollback|deadlock)", 0, 1),
            new RuleTemplate("数据库审计", "主从配置变更", "simple", 5, 95, "(?i)(change master|reset master|replica)", 0, 1),
            new RuleTemplate("数据库审计", "SQL注入payload", "simple", 5, 95, "(?i)(union.*select|information_schema)", 0, 1),
            new RuleTemplate("数据库审计", "慢查询异常", "aggregate", 2, 60, "(?i)(slow query|long query)", 300, 50),

            // ---- 合规基线类（20条）----
            new RuleTemplate("合规基线", "等保2.0-身份鉴别", "simple", 3, 75, "(?i)(弱口令|空口令|default password)", 0, 1),
            new RuleTemplate("合规基线", "等保2.0-访问控制", "simple", 4, 85, "(?i)(anonymous.*(access|login)|匿名.*访问)", 0, 1),
            new RuleTemplate("合规基线", "等保2.0-安全审计", "simple", 4, 85, "(?i)(audit.*(disable|stop)|审计.*(关闭|停止))", 0, 1),
            new RuleTemplate("合规基线", "等保2.0-数据完整性", "simple", 4, 85, "(?i)(integrity.*(fail|violation)|完整性.*(破坏|失败))", 0, 1),
            new RuleTemplate("合规基线", "等保2.0-数据保密性", "simple", 4, 85, "(?i)(encrypt.*(disable|off)|明文.*(传输|存储))", 0, 1),
            new RuleTemplate("合规基线", "等保2.0-入侵防范", "simple", 4, 85, "(?i)(intrusion|attack.*detect)", 0, 1),
            new RuleTemplate("合规基线", "等保2.0-恶意代码防范", "simple", 4, 85, "(?i)( antivirus.*(disabled|outdated)|防病毒.*(关闭|过期))", 0, 1),
            new RuleTemplate("合规基线", "等保2.0-剩余信息保护", "simple", 3, 72, "(?i)(residual.*(data|info)|未.*清除)", 0, 1),
            new RuleTemplate("合规基线", "等保2.0-通信加密", "simple", 4, 85, "(?i)(telnet|ftp.*plaintext|http.*(no tls|明文))", 0, 1),
            new RuleTemplate("合规基线", "密码策略过期", "simple", 3, 70, "(?i)(password.*(expire|never change)|密码.*(永不过期))", 0, 1),
            new RuleTemplate("合规基线", "默认账号未修改", "simple", 4, 85, "(?i)(default.*(admin|root|guest).*account)", 0, 1),
            new RuleTemplate("合规基线", "高危端口开放", "simple", 3, 75, "(?i)(port.*(23|445|3389|3306).*open|高危端口)", 0, 1),
            new RuleTemplate("合规基线", "系统补丁缺失", "simple", 3, 72, "(?i)(patch.*(missing|outdated)|补丁.*(缺失|未安装))", 0, 1),
            new RuleTemplate("合规基线", "防火墙关闭", "simple", 4, 85, "(?i)(firewall.*(disabled|stopped)|防火墙.*关闭)", 0, 1),
            new RuleTemplate("合规基线", "服务账户权限过大", "simple", 4, 85, "(?i)(service account.*(admin|root|domain admin))", 0, 1),
            new RuleTemplate("合规基线", "日志留存不足", "simple", 3, 72, "(?i)(retention.*(short|less than)|日志.*留存.*不足)", 0, 1),
            new RuleTemplate("合规基线", "敏感端口暴露公网", "simple", 5, 95, "(?i)(22|3389|3306).*(public|internet|公网)", 0, 1),
            new RuleTemplate("合规基线", "不必要服务运行", "simple", 2, 60, "(?i)(unnecessary.*service|telnet.*running)", 0, 1),
            new RuleTemplate("合规基线", "共享目录匿名", "simple", 4, 85, "(?i)(share.*(anonymous|everyone)|共享.*匿名)", 0, 1),
            new RuleTemplate("合规基线", "SSL证书过期", "simple", 3, 70, "(?i)(ssl.*(certificate.*expired|证书.*过期))", 0, 1),

            // ---- 应用攻击/其他类（补足到200+）----
            new RuleTemplate("应用攻击", "Struts2漏洞利用", "simple", 5, 95, "(?i)(struts2|ognl.*(java|processbuilder))", 0, 1),
            new RuleTemplate("应用攻击", "Fastjson反序列化", "simple", 5, 95, "(?i)(fastjson.*(@type|autoType))", 0, 1),
            new RuleTemplate("应用攻击", "Shiro反序列化", "simple", 5, 95, "(?i)(shiro.*(rememberme|cipherKey))", 0, 1),
            new RuleTemplate("应用攻击", "Weblogic漏洞", "simple", 5, 95, "(?i)(weblogic.*(wls-wsat|xml.*decoder))", 0, 1),
            new RuleTemplate("应用攻击", "ThinkPHP漏洞", "simple", 5, 92, "(?i)(thinkphp.*(invokefunction|getcontents))", 0, 1),
            new RuleTemplate("应用攻击", "Path traversal", "simple", 4, 88, "(?i)(\\.\\./)+.*(etc/passwd|win.ini)", 0, 1),
            new RuleTemplate("应用攻击", "恶意请求头", "simple", 3, 72, "(?i)(x-forwarded-for.*(127|localhost)|user-agent.*(scanner))", 0, 1),
            new RuleTemplate("应用攻击", "JSON注入", "simple", 4, 85, "(?i)(json.*(injection|\\$\\{jndi))", 0, 1),
            new RuleTemplate("应用攻击", "XML炸弹", "simple", 4, 88, "(?i)(billion laughs|xml bomb|quadratic blowup)", 0, 1),
            new RuleTemplate("应用攻击", "HTTP请求走私", "simple", 5, 92, "(?i)(request smuggling|transfer-encoding.*content-length)", 0, 1),
            new RuleTemplate("应用攻击", "竞争条件攻击", "simple", 4, 85, "(?i)(race condition|toctou)", 0, 1),
            new RuleTemplate("应用攻击", "业务逻辑漏洞", "simple", 4, 85, "(?i)(business logic.*(abuse|bypass)|负数.*(金额|数量))", 0, 1),
            new RuleTemplate("应用攻击", "短信轰炸", "aggregate", 3, 75, "(?i)(sms.*send|短信.*发送)", 60, 20),
            new RuleTemplate("应用攻击", "验证码绕过", "simple", 4, 85, "(?i)(captcha.*(bypass|ocr|fail))", 0, 1),
            new RuleTemplate("应用攻击", "爬虫抓取", "aggregate", 2, 60, "(?i)(crawler|spider|scrapy)", 300, 100),
            new RuleTemplate("应用攻击", "接口滥用", "aggregate", 3, 72, "(?i)(api.*abuse|rate limit.*exceed)", 300, 50),
            new RuleTemplate("应用攻击", "CSRF Token缺失", "simple", 3, 70, "(?i)(csrf.*(missing|invalid))", 0, 1),
            new RuleTemplate("应用攻击", "点击劫持", "simple", 3, 70, "(?i)(clickjacking|x-frame-options.*missing)", 0, 1),
            new RuleTemplate("应用攻击", "开放重定向", "simple", 3, 72, "(?i)(open redirect|redirect.*(external|untrusted))", 0, 1),
            new RuleTemplate("应用攻击", "CORS配置错误", "simple", 3, 70, "(?i)(cors.*(misconfig|wildcard|\\*))", 0, 1)
    );

    public void loadIfEmpty() {
        long count = ruleMapper.countBuiltin();
        if (count > 0) {
            // 老库升级：已有规则跳过插入，但仍需幂等回填 ATT&CK 映射字段
            try {
                int n = ruleMapper.backfillAttackTactic();
                if (n > 0) log.info("已为 {} 条存量规则回填 ATT&CK 映射", n);
            } catch (Exception e) {
                log.debug("ATT&CK 回填跳过（表结构可能未升级）: {}", e.getMessage());
            }
            log.info("内置规则已存在，共 {} 条，跳过加载", count);
            return;
        }
        List<SecurityRule> rules = new ArrayList<>();
        int seq = 1;
        for (RuleTemplate t : TEMPLATES) {
            // 原实现为每个模板派生 10 条正则完全相同的变体，导致每条日志要重复执行
            // 10 倍正则匹配。此处按模板 1:1 落库（模板数已 ≥200），显著降低 CPU 消耗。
            SecurityRule r = new SecurityRule();
            r.setRuleCode(String.format("BUILTIN-%03d", seq++));
            r.setRuleName(t.namePrefix());
            r.setRuleCategory(t.category());
            // P0：按规则分类自动映射 ATT&CK 战术/技术，供覆盖度报表聚合
            AttackTactic.Mapping atk = AttackTactic.of(t.category());
            if (atk != null) {
                r.setAttackTactic(atk.tactic());
                r.setAttackTacticName(atk.tacticName());
                r.setAttackTechnique(atk.technique());
            }
            r.setRuleType(t.type());
            r.setThreatLevel(t.level());
            r.setRiskScore(t.risk());
            r.setConditionExpr(t.regex());
            r.setTimeWindow(t.window());
            r.setThreshold(t.threshold());
            r.setDescription(t.category() + "检测规则：" + t.namePrefix());
            r.setBuiltin(1);
            r.setEnabled(1);
            r.setHitCount(0L);
            rules.add(r);
        }
        // 批量插入
        for (SecurityRule r : rules) {
            ruleMapper.insert(r);
        }
        log.info("已加载内置规则 {} 条", rules.size());
    }
}
