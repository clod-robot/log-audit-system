package com.audit.service;

import com.audit.concurrent.MetricsCollector;
import com.audit.entity.AlertEvent;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.nio.file.FileStore;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 服务器系统资源指标服务（CPU / 内存 / 磁盘分区）
 *
 * <p>设计要点（推送最佳实践）：
 * <ul>
 *   <li>采集与推送解耦：系统资源采集 10 秒一次（CPU 采样本身需要观测窗口，
 *       且磁盘 statfs/内存读取有内核开销），结果缓存在内存快照中；
 *       SSE 每 3 秒推送时直接读缓存快照，不重复采集，保证大屏高频刷新
 *       却不给服务器增加额外负载。</li>
 *   <li>告警采用「状态沿触发 + 滞回区间」：指标向上突破告警阈值才产生告警
 *       （进入告警态），回落后必须降到恢复阈值以下才消除（避免在阈值边缘
 *       反复震荡产生告警风暴）；恢复时产生一条低级别「已恢复」事件便于审计闭环。</li>
 *   <li>磁盘只统计真实数据分区：过滤 tmpfs/overlay/docker/proc 等虚拟文件系统，
 *       小于 1GB 的分区（如部分 /boot）忽略。</li>
 * </ul>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SystemMetricsService {

    private final AlertService alertService;
    private final MetricsCollector metrics;

    /** com.sun.management.OperatingSystemMXBean：JDK 内置系统级指标，无需第三方依赖 */
    private final com.sun.management.OperatingSystemMXBean osBean =
            (com.sun.management.OperatingSystemMXBean) java.lang.management.ManagementFactory.getOperatingSystemMXBean();

    /** 缓存的系统资源快照（SSE 推送直接读取） */
    private volatile Map<String, Object> snapshot = Map.of();

    /** 告警状态机：resourceKey -> 是否处于告警态 */
    private final Map<String, Boolean> alarming = new ConcurrentHashMap<>();

    /** 告警阈值（%）与恢复阈值（滞回，低于该值消除告警态） */
    static final double CPU_ALERT = 85, CPU_RECOVER = 80;
    static final double MEM_ALERT = 90, MEM_RECOVER = 85;
    static final double DISK_ALERT = 90, DISK_RECOVER = 88;

    /** 虚拟文件系统过滤（不作为数据盘统计） */
    private static final String[] VIRTUAL_FS = {
            "tmpfs", "overlay", "proc", "sysfs", "devtmpfs", "squashfs", "ramfs", "cgroup", "devfs", "cgroup2fs"
    };
    /** 虚拟挂载路径前缀 */
    private static final String[] VIRTUAL_MOUNT = {
            "/proc", "/sys", "/dev", "/run", "/snap", "/var/lib/docker", "/var/lib/kubelet", "/boot/efi"
    };

    /** 定时采集：10 秒一次，刷新缓存快照并评估告警（独立于 SSE 推送频率） */
    @Scheduled(fixedDelay = 10_000, initialDelay = 8_000)
    public void collect() {
        if (!com.audit.utils.RoleGuard.isWeb()) return; // 定时任务仅 web 主进程执行
        try {
            refresh();
        } catch (Exception e) {
            log.warn("系统资源采集失败: {}", e.getMessage());
        }
    }

    /** 采集一次并写入缓存快照（供 SSE 推送与手动刷新调用） */
    public void refresh() {
        Map<String, Object> m = new LinkedHashMap<>();

        // ---------- CPU ----------
        double cpu = osBean.getCpuLoad() * 100; // 首次调用或未知时可能为负数
        if (cpu < 0) cpu = 0;
        double loadAvg = osBean.getSystemLoadAverage();
        Map<String, Object> cpuMap = new LinkedHashMap<>();
        cpuMap.put("pct", round1(cpu));
        cpuMap.put("cores", osBean.getAvailableProcessors());
        cpuMap.put("loadAvg", loadAvg < 0 ? null : round2(loadAvg));
        m.put("cpu", cpuMap);

        // ---------- 内存（物理内存，非 JVM 堆） ----------
        long totalMem = osBean.getTotalMemorySize();
        long freeMem = osBean.getFreeMemorySize();
        double memPct = totalMem > 0 ? (totalMem - freeMem) * 100.0 / totalMem : 0;
        Map<String, Object> memMap = new LinkedHashMap<>();
        memMap.put("pct", round1(memPct));
        memMap.put("usedGb", round2((totalMem - freeMem) / 1073741824.0));
        memMap.put("totalGb", round2(totalMem / 1073741824.0));
        m.put("mem", memMap);

        // ---------- 磁盘分区 ----------
        Map<String, Map<String, Object>> diskByMount = new LinkedHashMap<>();
        for (FileStore fs : FileSystems.getDefault().getFileStores()) {
            String mount = String.valueOf(fs); // Linux 上 FileStore.toString() 即挂载点
            if (isVirtual(mount, fs.type())) continue;
            try {
                long total = fs.getTotalSpace();
                if (total < 1_073_741_824L) continue; // <1GB 忽略
                long usable = fs.getUsableSpace();
                double pct = (total - usable) * 100.0 / total;
                // 同一挂载点可能出现多条（bind mount 等），保留使用率最高的一条
                Map<String, Object> d = diskByMount.get(mount);
                if (d == null || pct > (double) d.get("pct")) {
                    Map<String, Object> dm = new LinkedHashMap<>();
                    dm.put("mount", mount);
                    dm.put("type", fs.type());
                    dm.put("pct", round1(pct));
                    dm.put("usedGb", round2((total - usable) / 1073741824.0));
                    dm.put("totalGb", round2(total / 1073741824.0));
                    diskByMount.put(mount, dm);
                }
            } catch (Exception ignored) {
            }
        }
        m.put("disks", new ArrayList<>(diskByMount.values()));
        m.put("ts", LocalDateTime.now().toString());
        snapshot = m;

        evaluateAlerts(cpu, memPct, diskByMount);
    }

    /** 当前缓存快照（SSE 推送使用） */
    public Map<String, Object> snapshot() {
        return snapshot;
    }

    // ---------------- 告警评估（状态沿 + 滞回） ----------------

    private void evaluateAlerts(double cpu, double memPct, Map<String, Map<String, Object>> disks) {
        // CPU
        checkResource("cpu", cpu, CPU_ALERT, CPU_RECOVER, "服务器CPU使用率过高",
                String.format("CPU使用率 %.1f%%（%d 核），负载均值 %s", cpu, osBean.getAvailableProcessors(),
                        osBean.getSystemLoadAverage() < 0 ? "-" : String.valueOf(round2(osBean.getSystemLoadAverage()))));

        // 内存
        checkResource("mem", memPct, MEM_ALERT, MEM_RECOVER, "服务器内存使用率过高",
                String.format("内存使用率 %.1f%%（已用 %.1fGB / 共 %.1fGB）",
                        memPct, (osBean.getTotalMemorySize() - osBean.getFreeMemorySize()) / 1073741824.0,
                        osBean.getTotalMemorySize() / 1073741824.0));

        // 磁盘（逐分区独立评估）
        for (Map<String, Object> d : disks.values()) {
            String key = "disk:" + d.get("mount");
            double pct = (double) d.get("pct");
            checkResource(key, pct, DISK_ALERT, DISK_RECOVER, "磁盘分区空间不足",
                    String.format("分区 %s 使用率 %.1f%%（已用 %.1fGB / 共 %.1fGB）",
                            d.get("mount"), pct, d.get("usedGb"), d.get("totalGb")));
        }
    }

    /**
     * 单项资源状态机评估：
     * 未告警 && 超告警阈值 → 产生告警并进入告警态；
     * 告警中 && 回落到恢复阈值以下 → 产生恢复事件并退出告警态。
     */
    private void checkResource(String key, double pct, double alertAt, double recoverAt,
                               String title, String detail) {
        boolean was = Boolean.TRUE.equals(alarming.get(key));
        String name = key.startsWith("disk:") ? key.substring(5) : key;
        if (!was && pct >= alertAt) {
            alarming.put(key, Boolean.TRUE);
            int level = pct >= 95 ? 4 : 3; // ≥95 高危，85-95 中危
            raiseAlert(title, "系统资源", level, detail, name, true);
            log.warn("系统资源告警[进入]: {} = {}%", key, round1(pct));
        } else if (was && pct < recoverAt) {
            alarming.put(key, Boolean.FALSE);
            raiseAlert(title + "（已恢复）", "系统资源", 1,
                    String.format("%s 已回落至 %.1f%%，低于恢复阈值 %s%%", detail, pct, recoverAt), name, false);
            log.info("系统资源告警[恢复]: {} = {}%", key, round1(pct));
        }
    }

    /** 写入告警中心（复用通知分发/响应联动链路；恢复事件直接闭环不占用待处置队列） */
    private void raiseAlert(String title, String type, int level, String detail, String resource, boolean firing) {
        try {
            AlertEvent alert = new AlertEvent();
            alert.setEventId(UUID.randomUUID().toString().replace("-", ""));
            alert.setAlertTitle(title + " - " + resource);
            alert.setAlertType(type);
            alert.setThreatLevel(level);
            alert.setRuleName("SYSTEM-RESOURCE");
            alert.setAssetName("日志审计服务器");
            alert.setRiskScore(firing ? (level == 4 ? 80 : 50) : 10);
            alert.setRawMessage(detail);
            alert.setEventTime(LocalDateTime.now());
            // 触发告警 → 未处理(0)进入待处置队列；恢复事件 → 直接已闭环(3)，避免污染待处置统计
            alert.setStatus(firing ? 0 : 3);
            alertService.createAlert(alert);
            metrics.increment(firing ? "alerts.sysResource.fired" : "alerts.sysResource.recovered");
        } catch (Exception e) {
            log.error("系统资源告警落库失败: {}", e.getMessage());
        }
    }

    private static boolean isVirtual(String mount, String type) {
        String t = type == null ? "" : type.toLowerCase();
        for (String v : VIRTUAL_FS) {
            if (t.equals(v) || t.startsWith(v)) return true;
        }
        for (String p : VIRTUAL_MOUNT) {
            if (mount.startsWith(p)) return true;
        }
        return false;
    }

    private static double round1(double v) { return Math.round(v * 10) / 10.0; }

    private static double round2(double v) { return Math.round(v * 100) / 100.0; }
}
