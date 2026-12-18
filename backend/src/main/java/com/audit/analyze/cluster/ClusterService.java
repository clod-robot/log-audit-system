package com.audit.analyze.cluster;

import com.audit.entity.ClusterHeartbeat;
import com.audit.entity.ClusterNode;
import com.audit.mapper.ClusterHeartbeatMapper;
import com.audit.mapper.ClusterNodeMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.*;

/** 分布式节点：注册 / 心跳 / 离线判定 / 集中监控 */
@Slf4j
@Service
@RequiredArgsConstructor
public class ClusterService {

    private static final Set<String> NODE_TYPES = Set.of("CENTRAL", "COLLECTOR", "STORAGE", "ANALYSIS");
    private static final long OFFLINE_SECONDS = 90;

    private final ClusterNodeMapper nodeMapper;
    private final ClusterHeartbeatMapper heartbeatMapper;

    public List<ClusterNode> nodes() {
        return nodeMapper.selectAllOrderedByType();
    }

    public Map<String, Object> summary() {
        List<ClusterNode> all = nodes();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("total", all.size());
        m.put("online", all.stream().filter(n -> Integer.valueOf(1).equals(n.getStatus())).count());
        m.put("offline", all.stream().filter(n -> !Integer.valueOf(1).equals(n.getStatus())).count());
        m.put("byType", all.stream().collect(java.util.stream.Collectors.groupingBy(
                n -> n.getNodeType() == null ? "OTHER" : n.getNodeType(),
                java.util.stream.Collectors.counting())));
        m.put("totalLogs", all.stream().mapToLong(n -> n.getLogCount() == null ? 0 : n.getLogCount()).sum());
        return m;
    }

    /** 节点注册（管理端创建） */
    public String save(ClusterNode node) {
        if (node.getNodeCode() == null || node.getNodeCode().isBlank()) return "节点编码不能为空";
        if (node.getNodeType() != null && !NODE_TYPES.contains(node.getNodeType())) return "节点类型非法";
        ClusterNode exist = nodeMapper.selectByNodeCode(node.getNodeCode());
        if (exist == null) {
            node.setStatus(0);
            node.setDeleted(0L);
            nodeMapper.insert(node);
        } else {
            ClusterNode u = new ClusterNode();
            u.setId(exist.getId());
            u.setNodeName(node.getNodeName());
            u.setNodeType(node.getNodeType());
            u.setHostIp(node.getHostIp());
            u.setZone(node.getZone());
            u.setEndpoint(node.getEndpoint());
            u.setVersion(node.getVersion());
            u.setRemark(node.getRemark());
            u.setUpdateTime(LocalDateTime.now());
            nodeMapper.updateById(u);
        }
        return null;
    }

    public boolean delete(Long id) {
        return nodeMapper.deleteById(id) > 0;
    }

    /** 心跳上报：节点不存在时自动注册为采集节点（需管理端 JWT） */
    @Transactional(rollbackFor = Exception.class)
    public Map<String, Object> heartbeat(String nodeCode, Integer cpu, Integer memory,
                                         Long logCount, String detail) {
        if (nodeCode == null || nodeCode.isBlank() || nodeCode.length() > 64) {
            return Map.of("accepted", false, "reason", "节点编码非法");
        }
        ClusterNode node = nodeMapper.selectByNodeCode(nodeCode);
        boolean isNew = node == null;
        if (isNew) {
            node = new ClusterNode();
            node.setNodeCode(nodeCode);
            node.setNodeName(nodeCode);
            node.setNodeType("COLLECTOR");
            node.setDeleted(0L);
        }
        node.setStatus(1);
        node.setCpuUsage(cpu);
        node.setMemoryUsage(memory);
        node.setLogCount(logCount);
        node.setHeartbeatTime(LocalDateTime.now());
        if (isNew) {
            try {
                nodeMapper.insert(node);
            } catch (org.springframework.dao.DuplicateKeyException e) {
                // 修复：首次心跳并发注册的 select-then-insert 竞态——两个事务都查到 null
                // 并各自 insert，其一因唯一键冲突整体回滚丢心跳。冲突后降级为更新。
                ClusterNode existing = nodeMapper.selectByNodeCode(nodeCode);
                if (existing == null) throw e;
                node.setId(existing.getId());
                nodeMapper.updateById(node);
            }
        } else {
            nodeMapper.updateById(node);
        }
        ClusterHeartbeat h = new ClusterHeartbeat();
        h.setNodeCode(nodeCode);
        h.setCpuUsage(cpu);
        h.setMemoryUsage(memory);
        h.setLogCount(logCount);
        h.setStatus(1);
        h.setDetail(detail == null ? null : detail.substring(0, Math.min(200, detail.length())));
        heartbeatMapper.insert(h);
        return Map.of("accepted", true, "serverTime", LocalDateTime.now());
    }

    /** 心跳历史只保留 7 天，避免高频上报把表撑爆 */
    @Scheduled(cron = "0 15 3 * * ?")
    @Transactional(rollbackFor = Exception.class)
    public void purgeOldHeartbeats() {
        if (!com.audit.utils.RoleGuard.isWeb()) return; // 定时任务仅 web 主进程执行
        int deleted = heartbeatMapper.deleteOlderThan(LocalDateTime.now().minusDays(7));
        if (deleted > 0) log.info("清理过期节点心跳 {} 条", deleted);
    }

    public List<ClusterHeartbeat> heartbeats(String nodeCode, int limit) {
        int safe = Math.max(1, Math.min(500, limit));
        String code = nodeCode == null || nodeCode.isBlank() ? null : nodeCode;
        return heartbeatMapper.selectRecent(code, safe);
    }

    /** 定时剔除失联节点（默认 90 秒无心跳判定离线） */
    @Scheduled(fixedDelayString = "${audit.cluster.sweep-ms:60000}", initialDelay = 120000)
    public void sweepOffline() {
        if (!com.audit.utils.RoleGuard.isWeb()) return; // 定时任务仅 web 主进程执行
        try {
            LocalDateTime threshold = LocalDateTime.now().minusSeconds(OFFLINE_SECONDS);
            for (ClusterNode n : nodeMapper.selectOnline()) {
                if (n.getHeartbeatTime() == null || n.getHeartbeatTime().isBefore(threshold)) {
                    n.setStatus(0);
                    nodeMapper.updateById(n);
                }
            }
        } catch (Exception e) {
            log.warn("节点离线扫描失败: {}", e.getMessage());
        }
    }
}
