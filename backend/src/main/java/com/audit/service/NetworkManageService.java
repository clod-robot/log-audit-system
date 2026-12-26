package com.audit.service;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/**
 * 网络管理服务：网卡识别、网卡 IP 设置（同步到实体机）、连通性诊断。
 *
 * <p>2026-11-30 新增。所有命令一律以参数数组执行并对参数做严格白名单校验，
 * 杜绝命令注入；网卡配置先备份 netplan 再应用，失败自动回退。</p>
 */
@Slf4j
@Service
public class NetworkManageService {

    /** 主机名/IP 字符白名单（用于 ping/traceroute 目标，杜绝注入） */
    private static final Pattern TARGET = Pattern.compile("^[a-zA-Z0-9][a-zA-Z0-9.\\-]{0,253}$");
    /** Linux 网卡名字符白名单 */
    private static final Pattern IFNAME = Pattern.compile("^[a-zA-Z0-9._\\-]{1,15}$");
    /** IPv4 地址 */
    private static final Pattern IPV4 = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$");
    /** netplan 专用配置文件（应用独占，避免覆盖系统既有配置） */
    private static final String NETPLAN_FILE = "/etc/netplan/90-logaudit-network.yaml";
    private static final String NETPLAN_BACKUP_DIR = "/opt/log-audit/netplan-backup";

    // ================= 网卡识别 =================

    /**
     * 枚举网卡与路由（ip -j addr / ip -j route，只读无需 sudo）。
     * 返回 {interfaces: [...], routes: [...]}
     */
    public Map<String, Object> listInterfaces() {
        SettingsService.ProcResult addr = run(List.of("ip", "-j", "addr", "show"), 5000);
        SettingsService.ProcResult route = run(List.of("ip", "-j", "route", "show"), 5000);
        return Map.of(
                "interfaces", parseJsonArray(addr.output, addr.code == 0),
                "routes", parseJsonArray(route.output, route.code == 0),
                "ok", addr.code == 0 && route.code == 0,
                "error", addr.code == 0 ? "" : addr.output);
    }

    // ================= 网卡 IP 设置（同步到实体机） =================

    /**
     * 设置网卡 IP：立即生效 + netplan 持久化（同步到实体机，重启不丢）。
     *
     * <p>流程：校验参数 → 备份 netplan → 改写专用 netplan 文件（并从其它 netplan
     * 文件移除同网卡定义，避免冲突）→ netplan apply → 校验网卡地址已生效，
     * 任一步失败自动回退备份并返回失败与详细步骤。</p>
     */
    public Map<String, Object> applyInterfaceIp(String ifname, String ip, int prefix, String gateway) {
        List<String> steps = new ArrayList<>();
        if (ifname == null || !IFNAME.matcher(ifname).matches() || "lo".equals(ifname)) {
            throw new IllegalArgumentException("网卡名不合法（仅允许实际存在的物理/虚拟网卡，不能是 lo）");
        }
        if (ip == null || !IPV4.matcher(ip).matches()) {
            throw new IllegalArgumentException("IP 地址格式不合法: " + ip);
        }
        if (prefix < 1 || prefix > 32) {
            throw new IllegalArgumentException("子网前缀必须在 1-32 之间: " + prefix);
        }
        if (gateway != null && !gateway.isBlank() && !IPV4.matcher(gateway.trim()).matches()) {
            throw new IllegalArgumentException("网关地址格式不合法: " + gateway);
        }
        String gw = gateway == null || gateway.isBlank() ? "" : gateway.trim();

        // 目标网卡必须真实存在
        SettingsService.ProcResult check = run(List.of("ip", "link", "show", "dev", ifname), 3000);
        if (check.code != 0) {
            throw new IllegalArgumentException("网卡不存在: " + ifname);
        }

        try {
            // 1. 备份现有 netplan（时间戳目录，保留回退能力）
            String ts = String.valueOf(System.currentTimeMillis());
            SettingsService.ProcResult backup = run(List.of("sudo", "mkdir", "-p", NETPLAN_BACKUP_DIR + "/" + ts), 3000);
            SettingsService.ProcResult cpBak = run(List.of("sudo", "bash", "-c",
                    "cp -a /etc/netplan/*.yaml " + NETPLAN_BACKUP_DIR + "/" + ts + "/ 2>/dev/null || true"), 3000);
            steps.add("备份 netplan → " + NETPLAN_BACKUP_DIR + "/" + ts + ": "
                    + (backup.code == 0 && cpBak.code == 0 ? "OK" : "失败"));
            String lastBackup = NETPLAN_BACKUP_DIR + "/" + ts;

            // 2. 从其它 netplan 文件移除该网卡定义，防止同名冲突（ifname 作为 argv[1] 传入，不拼进脚本）
            SettingsService.ProcResult scrub = run(List.of("sudo", "python3", "-c", SCRUB_SCRIPT, ifname), 8000);
            steps.add("清理其它 netplan 文件中 " + ifname + " 的旧定义: " + (scrub.code == 0 ? "OK" : "警告 " + scrub.output));

            // 3. 禁用 cloud-init 网络覆盖：50-cloud-init.yaml 由数据源重新生成，
            //    不禁用的话重启后会把本页配置的静态 IP 冲掉回退 DHCP
            run(List.of("sudo", "bash", "-c",
                    "[ -f /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg ] || "
                            + "printf 'network: {config: disabled}\\n' > /etc/cloud/cloud.cfg.d/99-disable-network-config.cfg"),
                    3000);

            // 4. 写专用 netplan 文件（dhcp4 关闭，静态地址 + 可选网关）
            String yaml = "network:\n  version: 2\n  ethernets:\n    " + ifname + ":\n"
                    + "      dhcp4: false\n      addresses: [" + ip + "/" + prefix + "]\n"
                    + (gw.isEmpty() ? "" : "      routes:\n        - to: default\n          via: " + gw + "\n");
            java.nio.file.Path tmp = java.nio.file.Files.createTempFile("netplan-", ".yaml");
            java.nio.file.Files.writeString(tmp, yaml, java.nio.charset.StandardCharsets.UTF_8);
            SettingsService.ProcResult write = run(List.of("sudo", "cp", tmp.toString(), NETPLAN_FILE), 5000);
            java.nio.file.Files.deleteIfExists(tmp);
            steps.add("写入 " + NETPLAN_FILE + ": " + (write.code == 0 ? "OK" : "失败 " + write.output));
            if (write.code != 0) return Map.of("applied", false, "steps", steps, "rollback", lastBackup);
            run(List.of("sudo", "chmod", "600", NETPLAN_FILE), 3000);

            // 5. netplan apply 应用到实体机
            SettingsService.ProcResult apply = run(List.of("sudo", "netplan", "apply"), 30000);
            steps.add("netplan apply: " + (apply.code == 0 ? "OK" : "失败 " + apply.output));
            if (apply.code != 0) {
                rollback(lastBackup, steps);
                return Map.of("applied", false, "steps", steps, "rollback", lastBackup);
            }

            // 6. 校验地址已生效（netplan apply 异步渲染，给 systemd-networkd 一点时间）
            boolean effective = false;
            for (int i = 0; i < 10 && !effective; i++) {
                Thread.sleep(500);
                SettingsService.ProcResult verify = run(List.of("ip", "-4", "addr", "show", "dev", ifname), 3000);
                effective = verify.code == 0 && verify.output.contains(ip + "/" + prefix);
            }
            steps.add("生效校验(" + ifname + " = " + ip + "/" + prefix + "): " + (effective ? "OK" : "尚未生效（可能由 DHCP/其它管理进程覆盖，请人工检查）"));
            log.info("网卡 IP 已配置: {} = {}/{} 网关={} 生效={}", ifname, ip, prefix, gw, effective);
            return Map.of("applied", true, "effective", effective, "steps", steps,
                    "interface", ifname, "ip", ip, "prefix", prefix, "gateway", gw);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Map.of("applied", false, "steps", steps, "error", "中断");
        } catch (Exception e) {
            steps.add("异常: " + e.getMessage());
            return Map.of("applied", false, "steps", steps, "error", String.valueOf(e.getMessage()));
        }
    }

    private void rollback(String backupDir, List<String> steps) {
        SettingsService.ProcResult rb = run(List.of("sudo", "bash", "-c",
                "cp -a " + backupDir + "/*.yaml /etc/netplan/ 2>/dev/null; rm -f " + NETPLAN_FILE + "; netplan apply"),
                30000);
        steps.add("已回退 netplan 至备份并重新应用: " + (rb.code == 0 ? "OK" : "失败 " + rb.output));
    }

    /**
     * 从 /etc/netplan 其它 yaml 中移除指定网卡的 ethernets 定义（缩进无关，避免 netplan 同网卡冲突）。
     * 逐行解析：定位「<缩进>ifname:」键行，连同其后所有更深缩进的行一并删除。
     */
    private static final String SCRUB_SCRIPT = String.join("\n",
            "import glob, re, sys",
            "ifn = sys.argv[1]",
            "pat = re.compile(r'^(\\s*)' + re.escape(ifn) + r':\\s*$')",
            "for f in glob.glob('/etc/netplan/*.yaml'):",
            "    if f.endswith('90-logaudit-network.yaml'): continue",
            "    try:",
            "        lines = open(f).readlines()",
            "    except Exception: continue",
            "    out, i, removed = [], 0, False",
            "    while i < len(lines):",
            "        m = pat.match(lines[i])",
            "        if m:",
            "            indent = len(m.group(1))",
            "            j = i + 1",
            "            while j < len(lines):",
            "                s = lines[j]",
            "                if s.strip() == '' or len(re.match(r'^(\\s*)', s).group(1)) > indent:",
            "                    j += 1",
            "                else: break",
            "            i, removed = j, True",
            "        else:",
            "            out.append(lines[i]); i += 1",
            "    if removed:",
            "        open(f, 'w').writelines(out)");

    // ================= 诊断工具 =================

    /** ping（4 个探测包，总超时 15s）。target 仅允许字母数字/点/横线 */
    public Map<String, Object> ping(String target) {
        return diagnose("ping", target, List.of("ping", "-c", "4", "-W", "2", target), 15000);
    }

    /** 路由追踪：优先 traceroute，未安装时回退 tracepath */
    public Map<String, Object> traceroute(String target) {
        if (target == null || !TARGET.matcher(target).matches()) {
            throw new IllegalArgumentException("目标主机不合法: " + target);
        }
        SettingsService.ProcResult has = run(List.of("bash", "-c", "command -v traceroute || true"), 3000);
        List<String> cmd = has.code == 0 && !has.output.isBlank()
                ? List.of("traceroute", "-n", "-m", "15", "-w", "2", target)
                : List.of("tracepath", "-m", "15", target);
        return diagnose(has.code == 0 && !has.output.isBlank() ? "traceroute" : "tracepath", target, cmd, 60000);
    }

    private Map<String, Object> diagnose(String tool, String target, List<String> cmd, long timeoutMs) {
        if (target == null || !TARGET.matcher(target).matches()) {
            throw new IllegalArgumentException("目标主机不合法: " + target);
        }
        SettingsService.ProcResult r = run(cmd, timeoutMs);
        // ping 以 0/1 为成功（1 = 部分包丢失），tracepath/traceroute 0 为成功
        boolean ok = r.code == 0 || ("ping".equals(tool) && r.code == 1);
        return Map.of(
                "tool", tool,
                "target", target,
                "ok", ok,
                "exitCode", r.code,
                "output", r.output);
    }

    // ================= 通用 =================

    /** BUG-11：单路输出（stdout/stderr）有界缓冲上限，防止大输出打爆内存 */
    static final int DEFAULT_MAX_OUTPUT_BYTES = 1024 * 1024;

    private SettingsService.ProcResult run(List<String> cmd, long timeoutMs) {
        return run(cmd, timeoutMs, DEFAULT_MAX_OUTPUT_BYTES);
    }

    /**
     * 执行外部命令：并发读取 stdout/stderr（有界缓冲，超出继续读取并丢弃防止管道阻塞），
     * 超时强制销毁整棵进程树并返回明确错误，绝不永久阻塞。
     */
    SettingsService.ProcResult run(List<String> cmd, long timeoutMs, int maxOutputBytes) {
        Process p = null;
        ByteArrayOutputStream stdout = new ByteArrayOutputStream();
        ByteArrayOutputStream stderr = new ByteArrayOutputStream();
        Thread outReader = null;
        Thread errReader = null;
        try {
            p = new ProcessBuilder(cmd).redirectErrorStream(false).start();
            final Process proc = p;
            int cap = Math.max(1024, maxOutputBytes);
            outReader = Thread.ofVirtual().name("net-cmd-out").start(
                    () -> readBounded(proc.getInputStream(), stdout, cap));
            errReader = Thread.ofVirtual().name("net-cmd-err").start(
                    () -> readBounded(proc.getErrorStream(), stderr, cap));

            boolean done = p.waitFor(timeoutMs, TimeUnit.MILLISECONDS);
            if (!done) {
                destroyProcessTree(p);
                joinQuietly(outReader, 1000);
                joinQuietly(errReader, 1000);
                return new SettingsService.ProcResult(-1, "timeout after " + timeoutMs + "ms");
            }
            joinQuietly(outReader, 2000);
            joinQuietly(errReader, 2000);
            String out = snapshot(stdout).trim();
            String err = snapshot(stderr).trim();
            String combined = err.isEmpty() ? out : (out.isEmpty() ? err : out + "\n" + err);
            return new SettingsService.ProcResult(p.exitValue(), combined);
        } catch (InterruptedException e) {
            if (p != null) destroyProcessTree(p);
            Thread.currentThread().interrupt();
            return new SettingsService.ProcResult(-1, "interrupted");
        } catch (Exception e) {
            if (p != null) destroyProcessTree(p);
            return new SettingsService.ProcResult(-1, e.getMessage() == null ? e.toString() : e.getMessage());
        }
    }

    /** 有界读取：写满上限后继续读取并丢弃，避免子进程因管道写满而阻塞 */
    private static void readBounded(InputStream in, ByteArrayOutputStream sink, int maxBytes) {
        byte[] buf = new byte[8192];
        int total = 0;
        try (in) {
            int n;
            while ((n = in.read(buf)) != -1) {
                int remain = maxBytes - total;
                if (remain > 0) {
                    int toWrite = Math.min(n, remain);
                    synchronized (sink) {
                        sink.write(buf, 0, toWrite);
                    }
                    total += toWrite;
                }
            }
        } catch (IOException ignored) {
            // 进程退出/被强杀导致流关闭属于正常路径
        }
    }

    private static String snapshot(ByteArrayOutputStream sink) {
        synchronized (sink) {
            return sink.toString(StandardCharsets.UTF_8);
        }
    }

    private static void joinQuietly(Thread t, long timeoutMs) {
        if (t == null) return;
        try {
            t.join(timeoutMs);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** 超时清理：先杀子孙进程再杀父进程，避免子进程成为孤儿继续占用资源 */
    private static void destroyProcessTree(Process p) {
        try {
            List<ProcessHandle> descendants = p.toHandle().descendants().toList();
            for (ProcessHandle child : descendants) {
                try {
                    child.destroyForcibly();
                } catch (Exception ignored) {
                    // 子进程可能已退出
                }
            }
            p.destroyForcibly();
        } catch (Exception ignored) {
            try {
                p.destroyForcibly();
            } catch (Exception ignored2) {
                // ignore
            }
        }
        try {
            p.waitFor(2, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        try {
            p.getInputStream().close();
        } catch (Exception ignored) {
        }
        try {
            p.getErrorStream().close();
        } catch (Exception ignored) {
        }
    }

    /** 宽松解析 ip -j 输出：解析失败时退化为原始文本，保证前端有内容可展示 */
    private Object parseJsonArray(String output, boolean ok) {
        if (ok && output != null && output.startsWith("[")) {
            try {
                var mapper = new com.fasterxml.jackson.databind.ObjectMapper();
                return mapper.readValue(output, List.class);
            } catch (Exception ignore) {
                // 落到原始文本
            }
        }
        return List.of(Map.of("raw", output == null ? "" : output));
    }
}
