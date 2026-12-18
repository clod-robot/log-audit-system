package com.audit.analyze.scenario;

import com.audit.entity.SecurityRule;
import com.audit.mapper.SecurityRuleMapper;
import com.audit.mapper.SecurityScenarioMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * CIS 最佳实践监控规则加载器（近百条）+ 设备运行异常规则（20 条）
 * <p>
 * CIS-XXX：覆盖 Linux / Windows / MySQL / 中间件 / 容器 / 账号口令 / 审计日志 / 加密传输
 * 八个方向的 CIS Benchmark 不安全配置与事件特征。
 * OPS-XXX：设备运行类异常特征，供「设备异常」场景使用。
 * 首次启动按编码前缀判断是否已加载，幂等。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class CisRuleLoader {

    private final SecurityRuleMapper ruleMapper;
    private final SecurityScenarioMapper scenarioMapper;

    private record R(String code, String name, int level, int risk, String regex) {}

    private static final List<R> CIS_RULES = List.of(
            // ---- CIS Linux（BUILTIN 范畴外的独立编码 CIS-001~020）----
            new R("CIS-001", "CIS-Linux root直接SSH登录", 3, 70, "(?i)permitrootlogin\\s+yes"),
            new R("CIS-002", "CIS-Linux 密码最小长度不足", 2, 60, "(?i)pass_?min_?len\\s+[0-7]\\b"),
            new R("CIS-003", "CIS-Linux 密码复杂度未启用", 3, 70, "(?i)ucredit\\s*=\\s*-?[0-1]\\b|minlen\\s*[<]=?\\s*[0-7]"),
            new R("CIS-004", "CIS-Linux 登录失败锁定未配置", 3, 70, "(?i)pam_faillock|pam_tally2.*(deny)"),
            new R("CIS-005", "CIS-Linux SUID/SGID异常文件", 4, 80, "(?i)(suid|sgid).*(found|detected|异常)"),
            new R("CIS-006", "CIS-Linux umask过宽", 2, 60, "(?i)umask\\s+0?[0-6][0-7]\\b"),
            new R("CIS-007", "CIS-Linux 单用户模式无认证", 3, 70, "(?i)rescue.*(no.*auth|无认证)"),
            new R("CIS-008", "CIS-Linux core dump未禁用", 2, 60, "(?i)core.*dump.*(enabled|开启)"),
            new R("CIS-009", "CIS-Linux auditd未运行", 3, 75, "(?i)auditd.*(not running|stopped|未运行)"),
            new R("CIS-010", "CIS-Linux cron任务未授权变更", 4, 85, "(?i)/etc/cron.*\\s*(write|modify|chmod|chown)"),
            new R("CIS-011", "CIS-Linux NIS/rsh等过时服务", 3, 70, "(?i)(nis|rsh|rlogin|tftp).*(running|enabled|启动)"),
            new R("CIS-012", "CIS-Linux NFS导出过宽", 3, 75, "(?i)/etc/exports.*\\(rw,no_root_squash"),
            new R("CIS-013", "CIS-Linux 非必要SUID移除失败", 2, 60, "(?i)suid.*(removed|cleanup).*(fail|失败)"),
            new R("CIS-014", "CIS-Linux GRUB未设密码", 3, 70, "(?i)grub.*(no.*password|未设置.*密码)"),
            new R("CIS-015", "CIS-Linux 空口令账号", 5, 90, "(?i)(empty password|空口令).*(account|账号)"),
            new R("CIS-016", "CIS-Linux PATH包含当前目录", 2, 60, "(?i)path.*[:=].*\\.(?::|$)"),
            new R("CIS-017", "CIS-Linux 非授权SSH密钥", 4, 80, "(?i)authorized_keys.*(new key|added|添加)"),
            new R("CIS-018", "CIS-Linux 防火墙(iptables/firewalld)停用", 3, 75, "(?i)(iptables|firewalld|nftables).*(stopped|disabled|停用)"),
            new R("CIS-019", "CIS-Linux SELinux/AppArmor被禁用", 3, 75, "(?i)(selinux|apparmor).*(disabled|permissive|禁用)"),
            new R("CIS-020", "CIS-Linux 用户密码过期策略缺失", 2, 60, "(?i)(pass_max_days|password.*(never expire|永不过期))"),

            // ---- CIS Windows（CIS-021~032）----
            new R("CIS-021", "CIS-Windows 密码策略不符", 3, 70, "(?i)(minimum password length|密码长度).*(under|低于)\\s*8"),
            new R("CIS-022", "CIS-Windows 账户锁定阈值未配置", 3, 70, "(?i)(account lockout|账户锁定).*(never|未配置|0次)"),
            new R("CIS-023", "CIS-Windows 来宾账户启用", 4, 80, "(?i)(guest account|来宾账户).*(enabled|启用)"),
            new R("CIS-024", "CIS-Windows 屏幕锁定未启用", 2, 60, "(?i)(screen saver|屏幕保护).*(disabled|未启用)"),
            new R("CIS-025", "CIS-Windows RDP未启用NLA", 4, 80, "(?i)(network level authentication|NLA).*(disabled|未启用)"),
            new R("CIS-026", "CIS-Windows UAC被关闭", 4, 80, "(?i)(uac|user account control).*(disabled|关闭)"),
            new R("CIS-027", "CIS-Windows SMBv1未禁用", 4, 85, "(?i)smbv1.*(enabled|未禁用|not disabled)"),
            new R("CIS-028", "CIS-Windows LLMNR/NetBIOS未禁用", 3, 70, "(?i)(llmnr|netbios).*(enabled|未禁用)"),
            new R("CIS-029", "CIS-Windows 自动播放未禁用", 2, 60, "(?i)(autorun|autoplay).*(enabled|未禁用)"),
            new R("CIS-030", "CIS-Windows 防火墙被关闭", 4, 80, "(?i)windows.*(firewall|防火墙).*(off|disabled|关闭)"),
            new R("CIS-031", "CIS-Windows bitlocker未启用", 2, 60, "(?i)bitlocker.*(not enabled|未启用)"),
            new R("CIS-032", "CIS-Windows 远程注册表开启", 3, 70, "(?i)remote registry.*(running|enabled|开启)"),

            // ---- CIS MySQL（CIS-033~042）----
            new R("CIS-033", "CIS-MySQL 匿名账号存在", 4, 85, "(?i)(anonymous user|匿名账号).*(mysql|database)"),
            new R("CIS-034", "CIS-MySQL test数据库未删除", 2, 60, "(?i)(test database|test库).*(exists|未删除)"),
            new R("CIS-035", "CIS-MySQL 远程root允许登录", 4, 85, "(?i)root.*(remote access|远程登录).*(allowed|允许)"),
            new R("CIS-036", "CIS-MySQL local_infile开启", 3, 70, "(?i)local_?infile\\s*=\\s*(1|ON)"),
            new R("CIS-037", "CIS-MySQL 旧口令插件", 3, 70, "(?i)(old_passwords|mysql_old_password)"),
            new R("CIS-038", "CIS-MySQL 日志未开启", 2, 60, "(?i)(general_log|log_bin|慢日志).*(OFF|disabled|未开启)"),
            new R("CIS-039", "CIS-MySQL secure_file_priv为空", 4, 80, "(?i)secure_file_priv\\s*(is empty|=\\s*''|为空)"),
            new R("CIS-040", "CIS-MySQL 无密码强度校验", 2, 60, "(?i)(validate_password|密码强度插件).*(not installed|未安装)"),
            new R("CIS-041", "CIS-MySQL 单管理员多主机访问", 3, 70, "(?i)(\\d{1,3}\\.){3}\\d{1,3}%.*(grant|授权).*(all privileges)"),
            new R("CIS-042", "CIS-MySQL master_info存储库不安全", 2, 60, "(?i)master_info_repository.*(FILE|文件)"),

            // ---- CIS 中间件 Nginx/Tomcat/Apache（CIS-043~050）----
            new R("CIS-043", "CIS-Nginx 目录列表开启", 3, 70, "(?i)autoindex\\s+on"),
            new R("CIS-044", "CIS-Nginx server_token未隐藏", 2, 60, "(?i)server_tokens\\s+on"),
            new R("CIS-045", "CIS-Nginx 弱SSL协议", 4, 80, "(?i)ssl_protocols.*(SSLv3|TLSv1\\b|TLSv1\\.0)"),
            new R("CIS-046", "CIS-Tomcat manager应用暴露", 4, 85, "(?i)tomcat.*(manager|host-manager).*(exposed|暴露|deployed)"),
            new R("CIS-047", "CIS-Tomcat 以root运行", 4, 85, "(?i)tomcat.*(run as root|以root运行)"),
            new R("CIS-048", "CIS-Apache 目录遍历允许", 3, 70, "(?i)options\\s+(indexes|\\+indexes|all)"),
            new R("CIS-049", "CIS-中间件 默认页面未移除", 2, 60, "(?i)(default page|默认页面).*(tomcat|nginx|apache).*(exposed|未移除)"),
            new R("CIS-050", "CIS-中间件 调试模式开启", 4, 80, "(?i)(debug mode|调试模式).*(enabled|开启)"),

            // ---- CIS Docker/K8s（CIS-051~060）----
            new R("CIS-051", "CIS-Docker daemon暴露2375端口", 5, 90, "(?i)docker.*2375.*(exposed|listening|监听)"),
            new R("CIS-052", "CIS-Docker 特权容器运行", 4, 85, "(?i)(privileged|特权).*(container|容器).*(true|运行)"),
            new R("CIS-053", "CIS-Docker root用户运行容器", 3, 70, "(?i)container.*(root user|root运行|user=root)"),
            new R("CIS-054", "CIS-Docker 挂载docker.sock", 5, 90, "(?i)/var/run/docker\\.sock.*(mounted|挂载)"),
            new R("CIS-055", "CIS-Docker host网络模式", 3, 75, "(?i)network.*(host mode|host模式)"),
            new R("CIS-056", "CIS-Docker 镜像无签名验证", 2, 60, "(?i)(content trust|镜像签名).*(disabled|未启用)"),
            new R("CIS-057", "CIS-Docker userns未启用", 2, 60, "(?i)(user namespace|用户命名空间).*(disabled|未启用)"),
            new R("CIS-058", "CIS-K8s 匿名API访问", 5, 90, "(?i)kube-apiserver.*anonymous.*(enabled|true)"),
            new R("CIS-059", "CIS-K8s dashboard未授权访问", 4, 85, "(?i)kubernetes dashboard.*(skip login|未授权访问)"),
            new R("CIS-060", "CIS-K8s etcd未启用TLS", 4, 85, "(?i)etcd.*(no tls|without.*cert|未启用.*证书)"),

            // ---- CIS 账号与口令策略（CIS-061~070）----
            new R("CIS-061", "CIS-口令90天未轮换", 2, 60, "(?i)(password age|口令有效期).*(exceed|超过)\\s*9[0-9]\\s*days"),
            new R("CIS-062", "CIS-口令历史重用未限制", 2, 60, "(?i)(password history|口令历史).*(remember|记忆).*[0-4]\\b"),
            new R("CIS-063", "CIS-共享账号检测", 3, 70, "(?i)(shared account|共享账号).*(multiple login|多人使用)"),
            new R("CIS-064", "CIS-离职账号未禁用", 4, 80, "(?i)(dormant account|离职账号|休眠账号).*(not disabled|未禁用)"),
            new R("CIS-065", "CIS-特权账号直连审计缺失", 3, 75, "(?i)(privileged|特权账号).*(without audit|无审计)"),
            new R("CIS-066", "CIS-多人共用root", 4, 80, "(?i)root.*(shared|多人).*(login|登录)"),
            new R("CIS-067", "CIS-账号唯一性校验失败", 3, 70, "(?i)(duplicate uid|重复UID|账号唯一性).*(conflict|冲突)"),
            new R("CIS-068", "CIS-口令明文存储", 5, 90, "(?i)(plaintext password|明文口令|password.*=.*['\"][a-z0-9]{6,}['\"])"),
            new R("CIS-069", "CIS-MFA未启用敏感系统", 3, 75, "(?i)(mfa|双因素).*(disabled|未启用).*(admin|管理)"),
            new R("CIS-070", "CIS-API密钥硬编码", 4, 85, "(?i)(api[_-]?key|secret).*(hardcode|硬编码|in code)"),

            // ---- CIS 审计与日志（CIS-071~080）----
            new R("CIS-071", "CIS-审计日志未远程转发", 2, 60, "(?i)(remote log|远程日志).*(disabled|未配置|未转发)"),
            new R("CIS-072", "CIS-日志保留期不足180天", 3, 70, "(?i)(retention|保留期).*(under|不足|less than).*(180|6个月)"),
            new R("CIS-073", "CIS-rsyslog/syslog未启用", 3, 70, "(?i)(rsyslog|syslog-ng).*(stopped|disabled|停止)"),
            new R("CIS-074", "CIS-日志文件权限过宽", 3, 70, "(?i)(log file|日志文件).*(world.?writable|777|权限过宽)"),
            new R("CIS-075", "CIS-时间同步未配置", 3, 70, "(?i)(ntp|chrony|timesync).*(disabled|未配置)"),
            new R("CIS-076", "CIS-登录审计缺失", 3, 75, "(?i)(login audit|登录审计).*(disabled|未记录)"),
            new R("CIS-077", "CIS-命令审计未开启", 3, 75, "(?i)(command audit|命令审计|snoopy).*(disabled|未开启)"),
            new R("CIS-078", "CIS-日志被轮转过频", 2, 60, "(?i)(logrotate|日志轮转).*(hourly|过频)"),
            new R("CIS-079", "CIS-审计日志未防篡改", 4, 80, "(?i)(audit log|审计日志).*(append only|不可变).*(disabled|未启用)"),
            new R("CIS-080", "CIS-sudo日志缺失", 2, 60, "(?i)sudo.*logging.*(disabled|未记录)"),

            // ---- CIS 加密传输（CIS-081~090）----
            new R("CIS-081", "CIS-Telnet服务启用", 4, 85, "(?i)telnet.*(enabled|running|启动)"),
            new R("CIS-082", "CIS-FTP明文传输启用", 3, 75, "(?i)(vsftpd|ftp).*(enabled|running|启动)"),
            new R("CIS-083", "CIS-HTTP未跳转HTTPS", 3, 70, "(?i)(http redirect|80端口).*(no https|未跳转|明文)"),
            new R("CIS-084", "CIS-弱加密套件", 4, 80, "(?i)(weak cipher|弱加密套件|RC4|3DES|MD5.*TLS)"),
            new R("CIS-085", "CIS-证书链不完整", 2, 60, "(?i)(certificate chain|证书链).*(incomplete|不完整)"),
            new R("CIS-086", "CIS-自签名证书", 3, 70, "(?i)(self.?signed|自签名).*(certificate|证书)"),
            new R("CIS-087", "CIS-SNMP默认团体字", 4, 85, "(?i)snmp.*(public|community.*default|默认团体字)"),
            new R("CIS-088", "CIS-数据库连接未加密", 3, 75, "(?i)(mysql|database).*(no ssl|without ssl|未加密连接)"),
            new R("CIS-089", "CIS-HSTS未启用", 2, 60, "(?i)hsts.*(not set|未启用|missing)"),
            new R("CIS-090", "CIS-内部系统明文口令传输", 4, 85, "(?i)(password.*over http|明文.*传输.*口令|form.*http.*(password|passwd))"),

            // ---- 设备运行异常规则 OPS-001~020（供设备异常场景使用）----
            new R("OPS-001", "设备日志输出中断", 3, 70, "(?i)(log.*(stop|中断|silence|no output)|syslog.*(stopped|停止))"),
            new R("OPS-002", "关键服务异常重启", 3, 70, "(?i)(service|服务).*(restart|restarted|failed|异常重启|crash)"),
            new R("OPS-003", "磁盘空间告警", 3, 70, "(?i)(disk.*(full|9[0-9]%|100%|no space|空间不足|使用率过高))"),
            new R("OPS-004", "CPU或内存过载", 3, 70, "(?i)((cpu|memory|内存).*(9[0-9]%|overload|过载|使用率过高))"),
            new R("OPS-005", "进程OOM或异常退出", 4, 80, "(?i)(oom|out of memory|killed process|进程.*(killed|crash|异常退出))"),
            new R("OPS-006", "数据库复制异常", 4, 80, "(?i)(replication.*(error|stop|lag|延迟)|slave.*(stop|error)|主从.*(异常|延迟))"),
            new R("OPS-007", "接口错误率突增", 3, 70, "(?i)(5xx.*(spike|rate|错误率)|http.*(500|502|503).*(spike|大量))"),
            new R("OPS-008", "设备配置篡改或回滚", 4, 80, "(?i)(config.*(rollback|changed|modified|篡改|回滚)|配置.*(变更|篡改|回滚))"),
            new R("OPS-009", "设备时间跳变", 2, 60, "(?i)(time.*(jump|drift|resync|跳变|漂移)|时钟.*(同步|跳变))"),
            new R("OPS-010", "双机HA主备切换", 3, 70, "(?i)(failover|vrrp.*(switch|切换)|主备.*(切换|抢占)|master.*(switch|切换))"),
            new R("OPS-011", "端口流量突增", 3, 70, "(?i)(interface.*(traffic|bandwidth).*(spike|exceeded|突增)|流量.*(突增|超阈值))"),
            new R("OPS-012", "链路或隧道Down", 3, 75, "(?i)((link|tunnel|interface).*(down|flap)|链路.*(down|中断)|隧道.*down)"),
            new R("OPS-013", "电源故障告警", 4, 75, "(?i)(power.*(fail|loss|supply.*alarm|故障)|电源.*(故障|告警|掉电))"),
            new R("OPS-014", "风扇或温度告警", 3, 70, "(?i)((fan|temperature).*(alarm|fail|high|告警|过高)|风扇.*(故障|告警))"),
            new R("OPS-015", "HA集群脑裂", 5, 90, "(?i)(split.?brain|脑裂|双主.*(冲突|出现))"),
            new R("OPS-016", "会话数超限", 3, 70, "(?i)(session.*(full|exceeded|table full|超限)|会话.*(超限|表满))"),
            new R("OPS-017", "License过期告警", 2, 60, "(?i)(license.*(expire|expiring|过期)|授权.*(过期|即将到期))"),
            new R("OPS-018", "策略下发失败", 3, 70, "(?i)(policy.*(push.*fail|deploy.*fail|下发失败)|策略.*(下发失败|推送失败))"),
            new R("OPS-019", "RAID阵列异常", 4, 80, "(?i)(raid.*(degraded|failed|rebuild|降级|重建)|阵列.*(异常|降级))"),
            new R("OPS-020", "容器OOM或异常重启", 3, 70, "(?i)(container.*(restart|oom|killed|异常重启)|pod.*(evicted|restart|重启风暴))")
    );

    public void loadIfEmpty() {
        long cisLoaded = loadByPrefix("CIS-", "CIS基线");
        long opsLoaded = loadByPrefix("OPS-", "设备异常");
        log.info("CIS 最佳实践规则 {} 条 / 设备运行异常规则 {} 条 加载完成", cisLoaded, opsLoaded);
    }

    private long loadByPrefix(String prefix, String category) {
        // 修复历史版本生成的双横线编码（如 CIS--001）：先清理再重载
        long broken = scenarioMapper.countRulesByCodePrefix(prefix + "-");
        if (broken > 0) {
            log.warn("检测到 {} 条异常编码规则（{}-x），清理后重载", broken, prefix);
            scenarioMapper.deleteRulesByCodePrefix(prefix + "-");
        }
        long count = scenarioMapper.countRulesByCodePrefix(prefix);
        if (count > 0) return count;
        String base = prefix.endsWith("-") ? prefix.substring(0, prefix.length() - 1) : prefix;
        int seq = 1;
        int inserted = 0;
        for (R r : CIS_RULES) {
            if (!r.code().startsWith(prefix)) continue;
            SecurityRule rule = new SecurityRule();
            rule.setRuleCode(String.format("%s-%03d", base, seq++));
            rule.setRuleName(r.name());
            rule.setRuleCategory(category);
            rule.setRuleType("simple");
            rule.setThreatLevel(r.level());
            rule.setRiskScore(r.risk());
            rule.setConditionExpr(r.regex());
            rule.setTimeWindow(0);
            rule.setThreshold(1);
            rule.setDescription((category.equals("CIS基线") ? "CIS Benchmark 最佳实践监控：" : "设备运行异常监控：") + r.name());
            rule.setBuiltin(1);
            rule.setEnabled(1);
            rule.setHitCount(0L);
            try {
                ruleMapper.insert(rule);
                inserted++;
            } catch (Exception e) {
                log.debug("规则 {} 插入失败: {}", rule.getRuleCode(), e.getMessage());
            }
        }
        return inserted;
    }
}
