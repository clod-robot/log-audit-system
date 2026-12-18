package com.audit.analyze.asset;

import com.audit.entity.Asset;
import com.audit.entity.AssetLifecycleLog;
import com.audit.mapper.AssetLifecycleLogMapper;
import com.audit.mapper.AssetMapper;
import com.audit.mybatis.IdGen;
import jakarta.annotation.PreDestroy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.*;

/** 资产统一管理：自动发现、健康探测、风险评分、全生命周期留痕 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AssetLifecycleService {

    private static final int[] PROBE_PORTS = {22, 80, 443, 3306, 3389, 8080};
    private static final Set<String> VALID_LIFECYCLE = Set.of("DISCOVERED", "ACTIVE", "IDLE", "RETIRED");

    private final AssetMapper assetMapper;
    private final AssetLifecycleLogMapper logMapper;

    /** 资产探测线程池：复用虚拟线程，避免每次 probe 调用都新建线程池 */
    private final ExecutorService probePool = Executors.newVirtualThreadPerTaskExecutor();

    @PreDestroy
    public void shutdownProbePool() {
        probePool.shutdownNow();
    }

    /** 自动发现：从日志源/目的 IP 与采集节点中提炼候选资产并纳管 */
    public Map<String, Object> discover(int hours, int limit) {
        int h = Math.max(1, Math.min(168, hours));
        int max = Math.max(1, Math.min(500, limit));
        List<Map<String, Object>> candidates = assetMapper.candidateIps(LocalDateTime.now().minusHours(h));
        Set<String> known = new HashSet<>();
        for (Asset a : assetMapper.selectAllIps()) {
            if (a.getAssetIp() != null) known.add(a.getAssetIp().trim());
        }
        int created = 0, skipped = 0;
        List<Asset> fresh = new ArrayList<>();
        List<String> freshDetails = new ArrayList<>();
        for (Map<String, Object> c : candidates) {
            if (created >= max) break;
            String ip = c.get("ip") == null ? "" : String.valueOf(c.get("ip")).trim();
            if (ip.isEmpty() || known.contains(ip) || !isValidIp(ip)) { skipped++; continue; }
            Asset a = new Asset();
            a.setAssetName(ip);
            a.setAssetIp(ip);
            a.setAssetType(guessType(ip));
            a.setImportance(3);
            a.setStatus(0);
            a.setClassifiedLevel(3);
            a.setLifecycleStatus("DISCOVERED");
            a.setHealthStatus("UNKNOWN");
            a.setDiscoverSource("AUTO");
            a.setRiskScore(0);
            a.setAlertCount(0);
            a.setDeleted(0);
            Object last = c.get("lastTime");
            if (last instanceof java.sql.Timestamp ts) a.setLastSeenTime(ts.toLocalDateTime());
            else if (last instanceof LocalDateTime dt) a.setLastSeenTime(dt);
            fresh.add(a);
            freshDetails.add("自动发现：近" + h + "小时日志命中 " + c.get("cnt") + " 条");
            known.add(ip);
            created++;
        }
        if (!fresh.isEmpty()) {
            // 批量插入：一次 SQL 替代逐条 insert；先预取主键以便留痕引用
            long[] ids = IdGen.nextIds(fresh.size());
            LocalDateTime now = LocalDateTime.now();
            for (int i = 0; i < fresh.size(); i++) {
                Asset a = fresh.get(i);
                if (a.getId() == null) a.setId(ids[i]);
                if (a.getCreateTime() == null) a.setCreateTime(now);
                if (a.getUpdateTime() == null) a.setUpdateTime(now);
            }
            assetMapper.insertBatch(fresh);
            for (int i = 0; i < fresh.size(); i++) {
                writeLog(fresh.get(i), "DISCOVER", null, "DISCOVERED", "AUTO", freshDetails.get(i));
            }
        }
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("candidates", candidates.size());
        r.put("created", created);
        r.put("skipped", skipped);
        r.put("known", known.size());
        return r;
    }

    /** 健康探测：并发 TCP 端口探测，任一端口通即在线（虚拟线程，超时 400ms） */
    public Map<String, Object> probe(int limit) {
        int max = Math.max(1, Math.min(100, limit));
        List<Asset> assets = assetMapper.selectProbeCandidates(max);
        if (assets.isEmpty()) return Map.of("probed", 0, "online", 0, "offline", 0);
        List<Future<Boolean>> futures = new ArrayList<>(assets.size());
        for (Asset a : assets) {
            futures.add(probePool.submit(() -> isReachable(a.getAssetIp())));
        }
        int online = 0;
        List<Asset> changed = new ArrayList<>();
        Map<Asset, String> transitions = new LinkedHashMap<>();
        for (int i = 0; i < futures.size(); i++) {
            Asset a = assets.get(i);
            boolean up;
            try { up = futures.get(i).get(3, TimeUnit.SECONDS); }
            catch (Exception e) { up = false; }
            int prev = a.getStatus() == null ? 0 : a.getStatus();
            int now = up ? 1 : 0;
            a.setStatus(now);
            a.setHealthStatus(up ? "NORMAL" : "UNKNOWN");
            if (up) a.setLastSeenTime(LocalDateTime.now());
            changed.add(a);
            if (up) online++;
            if (prev != now) {
                transitions.put(a, now == 1 ? "离线->在线" : "在线->离线");
            }
        }
        if (!changed.isEmpty()) {
            // 批量更新：100 个资产原来 100 次 UPDATE，现在 1 次
            assetMapper.updateProbeBatch(changed);
        }
        for (Map.Entry<Asset, String> e : transitions.entrySet()) {
            writeLog(e.getKey(), "PROBE", e.getValue(), e.getValue(), "SYSTEM", "健康探测状态变化");
        }
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("probed", assets.size());
        r.put("online", online);
        r.put("offline", assets.size() - online);
        return r;
    }

    /** 风险评分刷新：告警数 + 最高威胁等级 + 资产重要度 → 0-100 分 */
    @Scheduled(fixedDelayString = "${audit.asset.risk-refresh-ms:300000}", initialDelay = 60000)
    public void refreshRisk() {
        if (!com.audit.utils.RoleGuard.isWeb()) return; // 定时任务仅 web 主进程执行
        try {
            Map<String, Map<String, Object>> risk = new HashMap<>();
            for (Map<String, Object> row : assetMapper.alertRiskByIp()) {
                Object ip = row.get("ip");
                if (ip != null) risk.put(String.valueOf(ip), row);
            }
            List<Asset> changed = new ArrayList<>();
            for (Asset a : assetMapper.selectAll()) {
                if (a.getAssetIp() == null) continue;
                Map<String, Object> r = risk.get(a.getAssetIp().trim());
                int cnt = r == null ? 0 : n(r.get("cnt"));
                int level = r == null ? 0 : n(r.get("maxLevel"));
                int importance = a.getImportance() == null ? 1 : a.getImportance();
                int score = Math.min(100, level * 12 + Math.min(cnt * 2, 40) + importance * 5);
                if (!Objects.equals(a.getRiskScore(), score) || !Objects.equals(a.getAlertCount(), cnt)) {
                    a.setRiskScore(score);
                    a.setAlertCount(cnt);
                    a.setHealthStatus(score >= 70 ? "CRITICAL" : score >= 40 ? "WARNING" : a.getHealthStatus());
                    changed.add(a);
                }
            }
            if (!changed.isEmpty()) {
                // 批量更新：把全量资产刷新中的逐条 UPDATE 合并为一次
                assetMapper.updateRiskBatch(changed);
            }
        } catch (Exception e) {
            log.warn("资产风险评分刷新失败: {}", e.getMessage());
        }
    }

    /** 生命周期状态变更（含留痕） */
    public boolean changeLifecycle(Long id, String status, String operator) {
        if (status == null || !VALID_LIFECYCLE.contains(status)) return false;
        Asset a = assetMapper.selectById(id);
        if (a == null) return false;
        String prev = a.getLifecycleStatus();
        a.setLifecycleStatus(status);
        if ("RETIRED".equals(status)) a.setStatus(0);
        assetMapper.updateById(a);
        writeLog(a, "CHANGE", prev, status, operator == null ? "SYSTEM" : operator, "生命周期状态变更");
        return true;
    }

    /** 资产画像：基础信息 + 等保定级 + 关联风险 TOP */
    public Map<String, Object> profile() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("topRisk", assetMapper.riskTop());
        m.put("recentDiscoveries", logMapper.selectRecentByAction("DISCOVER", 20));
        return m;
    }

    /** 资产详情：基本信息 + 最近生命周期记录 */
    public Map<String, Object> detail(Long id) {
        Asset a = assetMapper.selectById(id);
        if (a == null) return null;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("asset", a);
        m.put("history", logMapper.selectRecentByAssetId(id, 50));
        return m;
    }

    private void writeLog(Asset a, String action, String from, String to, String operator, String detail) {
        try {
            AssetLifecycleLog l = new AssetLifecycleLog();
            l.setAssetId(a.getId());
            l.setAssetName(a.getAssetName());
            l.setAction(action);
            l.setFromStatus(from);
            l.setToStatus(to);
            l.setOperator(operator);
            l.setDetail(detail);
            logMapper.insert(l);
        } catch (Exception e) {
            log.warn("资产留痕写入失败: {}", e.getMessage());
        }
    }

    /**
     * 端口并发探测：原来 6 个端口串行（最坏 6×400ms=2.4s，接近 3s 的整批超时），
     * 现在任一端口成功即返回，最坏约 400ms。
     */
    private boolean isReachable(String ip) {
        if (ip == null || ip.isBlank()) return false;
        ExecutorCompletionService<Boolean> completion = new ExecutorCompletionService<>(probePool);
        int submitted = 0;
        for (int port : PROBE_PORTS) {
            completion.submit(() -> tryConnect(ip, port));
            submitted++;
        }
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(600);
        for (int i = 0; i < submitted; i++) {
            long remain = deadline - System.nanoTime();
            if (remain <= 0) break;
            try {
                if (Boolean.TRUE.equals(completion.poll(remain, TimeUnit.NANOSECONDS).get())) {
                    return true;
                }
            } catch (Exception ignored) {
                // 单端口失败/超时，继续等待其余端口
            }
        }
        try { return InetAddress.getByName(ip).isReachable(400); }
        catch (Exception e) { return false; }
    }

    private static boolean tryConnect(String ip, int port) {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(ip, port), 400);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean isValidIp(String ip) {
        return ip.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}");
    }

    private static String guessType(String ip) {
        return ip.startsWith("127.") ? "应用" : "服务器";
    }

    private static int n(Object v) {
        return v instanceof Number num ? num.intValue() : 0;
    }
}
