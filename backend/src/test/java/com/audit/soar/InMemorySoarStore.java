package com.audit.soar;

import com.audit.entity.*;
import com.audit.mapper.SoarApprovalMapper;
import com.audit.mapper.SoarExecutionMapper;
import com.audit.mapper.SoarNodeRunMapper;
import com.audit.mapper.SoarPlaybookMapper;
import com.audit.mybatis.IdGen;

import java.io.Serializable;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.time.LocalDateTime;
import java.util.*;
import java.util.stream.Collectors;

/**
 * 测试用内存版 SOAR 数据层：提供 4 个 Mapper 实现（内部类），模拟 MyBatis 动态更新（只覆盖非空字段）、
 * 逻辑删除、读取返回副本（引擎对实体的修改必须经 updateById 才落库）等语义。
 */
public class InMemorySoarStore {

    public final Map<Long, SoarPlaybook> playbooks = new LinkedHashMap<>();
    public final Map<Long, SoarExecution> executions = new LinkedHashMap<>();
    public final Map<Long, SoarNodeRun> nodeRuns = new LinkedHashMap<>();
    public final Map<Long, SoarApproval> approvals = new LinkedHashMap<>();
    public int nodeRunInsertCount;

    private final SoarPlaybookMapper playbookMapper = new SoarPlaybookMapper() {
        @Override
        public SoarPlaybook selectByCode(String code) {
            if (code == null) return null;
            return playbooks.values().stream()
                    .filter(p -> alive(p.getDeleted()) && code.equals(p.getPlaybookCode()))
                    .map(InMemorySoarStore::copyOf).findFirst().orElse(null);
        }

        @Override
        public List<SoarPlaybook> selectAllOrdered() {
            return playbooks.values().stream().filter(p -> alive(p.getDeleted())).map(InMemorySoarStore::copyOf)
                    .sorted(Comparator.comparing((SoarPlaybook p) -> p.getCreateTime(),
                            Comparator.nullsLast(Comparator.reverseOrder()))
                            .thenComparing(p -> p.getId(), Comparator.reverseOrder()))
                    .collect(Collectors.toList());
        }

        @Override
        public List<SoarPlaybook> selectAutoEnabled() {
            return playbooks.values().stream()
                    .filter(p -> alive(p.getDeleted()) && Integer.valueOf(1).equals(p.getEnabled())
                            && Integer.valueOf(1).equals(p.getAutoExecute()))
                    .map(InMemorySoarStore::copyOf).collect(Collectors.toList());
        }

        @Override
        public long countAll() {
            return playbooks.values().stream().filter(p -> alive(p.getDeleted())).count();
        }

        @Override
        public long countEnabled() {
            return playbooks.values().stream()
                    .filter(p -> alive(p.getDeleted()) && Integer.valueOf(1).equals(p.getEnabled())).count();
        }

        @Override
        public int insert(SoarPlaybook e) {
            prepareInsert(e);
            playbooks.put(e.getId(), copyOf(e));
            return 1;
        }

        @Override
        public int updateById(SoarPlaybook patch) {
            SoarPlaybook cur = playbooks.get(patch.getId());
            if (cur == null || !alive(cur.getDeleted())) return 0;
            mergeNonNull(patch, cur);
            return 1;
        }

        @Override
        public SoarPlaybook selectById(Serializable id) {
            SoarPlaybook p = id == null ? null : playbooks.get(((Number) id).longValue());
            return p != null && alive(p.getDeleted()) ? copyOf(p) : null;
        }

        @Override
        public int deleteById(Serializable id) {
            SoarPlaybook p = id == null ? null : playbooks.get(((Number) id).longValue());
            if (p == null) return 0;
            setField(p, "deleted", ((Number) id).longValue());
            return 1;
        }

        @Override
        public List<SoarPlaybook> selectBatchIds(Collection<? extends Serializable> idList) {
            List<SoarPlaybook> out = new ArrayList<>();
            for (Serializable id : idList) {
                SoarPlaybook p = selectById(id);
                if (p != null) out.add(p);
            }
            return out;
        }
    };

    private final SoarExecutionMapper executionMapper = new SoarExecutionMapper() {
        private boolean match(SoarExecution e, String status, String playbookCode, Long alertId, Integer dryRun,
                              com.audit.security.DataScopeHelper.Scope scope) {
            boolean scoped = true;
            if (scope != null) {
                if ("SELF".equals(scope.mode())) {
                    scoped = Objects.equals(scope.username(), e.getOperator());
                } else {
                    scoped = scope.showUnassigned();
                }
            }
            return alive(e.getDeleted()) && scoped
                    && (status == null || status.equals(e.getStatus()))
                    && (playbookCode == null || playbookCode.equals(e.getPlaybookCode()))
                    && (alertId == null || alertId.equals(e.getAlertId()))
                    && (dryRun == null || dryRun.equals(e.getDryRun()));
        }

        @Override
        public List<SoarExecution> page(String status, String playbookCode, Long alertId, Integer dryRun, long offset, long limit,
                                        com.audit.security.DataScopeHelper.Scope scope) {
            List<SoarExecution> list = executions.values().stream()
                    .filter(e -> match(e, status, playbookCode, alertId, dryRun, scope))
                    .map(InMemorySoarStore::copyOf)
                    .sorted(Comparator.comparing((SoarExecution e) -> e.getCreateTime(),
                            Comparator.nullsLast(Comparator.reverseOrder()))
                            .thenComparing(e -> e.getId(), Comparator.reverseOrder()))
                    .collect(Collectors.toList());
            int from = (int) Math.min(list.size(), Math.max(0, offset));
            int to = (int) Math.min(list.size(), Math.max(0, offset) + Math.max(0, limit));
            return new ArrayList<>(list.subList(from, to));
        }

        @Override
        public long countPage(String status, String playbookCode, Long alertId, Integer dryRun,
                              com.audit.security.DataScopeHelper.Scope scope) {
            return executions.values().stream().filter(e -> match(e, status, playbookCode, alertId, dryRun, scope)).count();
        }

        @Override
        public List<SoarExecution> selectDueWaits(LocalDateTime now, int limit) {
            return executions.values().stream()
                    .filter(e -> alive(e.getDeleted()) && SoarExecution.STATUS_WAITING.equals(e.getStatus())
                            && e.getResumeAt() != null && !e.getResumeAt().isAfter(now))
                    .sorted(Comparator.comparing(SoarExecution::getResumeAt)).limit(limit)
                    .map(InMemorySoarStore::copyOf).collect(Collectors.toList());
        }

        @Override
        public List<SoarExecution> selectDueTimeouts(LocalDateTime now, int limit) {
            return executions.values().stream()
                    .filter(e -> alive(e.getDeleted()) && e.getDeadline() != null && !e.getDeadline().isAfter(now))
                    .filter(e -> SoarExecution.STATUS_RUNNING.equals(e.getStatus())
                            || SoarExecution.STATUS_WAITING.equals(e.getStatus())
                            || SoarExecution.STATUS_WAITING_APPROVAL.equals(e.getStatus()))
                    .sorted(Comparator.comparing(SoarExecution::getDeadline)).limit(limit)
                    .map(InMemorySoarStore::copyOf).collect(Collectors.toList());
        }

        @Override
        public int clearResumeAt(Long id) {
            SoarExecution e = executions.get(id);
            // 与 Mapper XML 一致：仅当 resume_at 非空时清空并返回 1（兼作多实例 WAIT 抢占）
            if (e == null || !alive(e.getDeleted()) || e.getResumeAt() == null) return 0;
            setField(e, "resumeAt", null);
            return 1;
        }

        @Override
        public int claimTimeout(Long id, LocalDateTime now) {
            SoarExecution e = executions.get(id);
            if (e == null || !alive(e.getDeleted())) return 0;
            boolean active = SoarExecution.STATUS_RUNNING.equals(e.getStatus())
                    || SoarExecution.STATUS_WAITING.equals(e.getStatus())
                    || SoarExecution.STATUS_WAITING_APPROVAL.equals(e.getStatus());
            if (!active || e.getDeadline() == null || e.getDeadline().isAfter(now)) return 0;
            setField(e, "status", SoarExecution.STATUS_FAILED);
            setField(e, "errorMsg", "执行超时");
            setField(e, "finishedAt", now);
            return 1;
        }

        @Override
        public long countActiveByPlaybook(Long playbookId) {
            return executions.values().stream()
                    .filter(e -> alive(e.getDeleted()) && Objects.equals(playbookId, e.getPlaybookId()))
                    .filter(e -> SoarExecution.STATUS_RUNNING.equals(e.getStatus())
                            || SoarExecution.STATUS_WAITING.equals(e.getStatus())
                            || SoarExecution.STATUS_WAITING_APPROVAL.equals(e.getStatus()))
                    .count();
        }

        @Override
        public List<Map<String, Object>> statusStats(LocalDateTime from) {
            Map<String, Long> counts = new LinkedHashMap<>();
            for (SoarExecution e : executions.values()) {
                if (!alive(e.getDeleted())) continue;
                if (from != null && (e.getCreateTime() == null || e.getCreateTime().isBefore(from))) continue;
                counts.merge(e.getStatus(), 1L, Long::sum);
            }
            List<Map<String, Object>> out = new ArrayList<>();
            for (Map.Entry<String, Long> en : counts.entrySet()) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("status", en.getKey());
                row.put("total", en.getValue());
                out.add(row);
            }
            return out;
        }

        @Override
        public long countActive() {
            return executions.values().stream()
                    .filter(e -> alive(e.getDeleted()) && (SoarExecution.STATUS_RUNNING.equals(e.getStatus())
                            || SoarExecution.STATUS_WAITING.equals(e.getStatus())
                            || SoarExecution.STATUS_WAITING_APPROVAL.equals(e.getStatus())))
                    .count();
        }

        @Override
        public int insert(SoarExecution e) {
            prepareInsert(e);
            executions.put(e.getId(), copyOf(e));
            return 1;
        }

        @Override
        public int updateById(SoarExecution patch) {
            SoarExecution cur = executions.get(patch.getId());
            if (cur == null || !alive(cur.getDeleted())) return 0;
            mergeNonNull(patch, cur);
            return 1;
        }

        @Override
        public SoarExecution selectById(Serializable id) {
            SoarExecution e = id == null ? null : executions.get(((Number) id).longValue());
            return e != null && alive(e.getDeleted()) ? copyOf(e) : null;
        }

        @Override
        public int deleteById(Serializable id) {
            SoarExecution e = id == null ? null : executions.get(((Number) id).longValue());
            if (e == null) return 0;
            setField(e, "deleted", ((Number) id).longValue());
            return 1;
        }

        @Override
        public List<SoarExecution> selectBatchIds(Collection<? extends Serializable> idList) {
            List<SoarExecution> out = new ArrayList<>();
            for (Serializable id : idList) {
                SoarExecution e = selectById(id);
                if (e != null) out.add(e);
            }
            return out;
        }

        @Override
        public List<Long> selectTerminalIdsBefore(LocalDateTime cutoff, int limit) {
            return executions.values().stream()
                    .filter(e -> alive(e.getDeleted())
                            && (SoarExecution.STATUS_SUCCEEDED.equals(e.getStatus())
                            || SoarExecution.STATUS_FAILED.equals(e.getStatus())
                            || SoarExecution.STATUS_CANCELLED.equals(e.getStatus()))
                            && e.getUpdateTime() != null && e.getUpdateTime().isBefore(cutoff))
                    .sorted(Comparator.comparing(SoarExecution::getUpdateTime).thenComparing(SoarExecution::getId))
                    .limit(limit).map(SoarExecution::getId).collect(Collectors.toList());
        }

        @Override
        public int logicalDeleteByIds(List<Long> ids) {
            if (ids == null) return 0;
            int n = 0;
            for (Long id : ids) {
                SoarExecution e = executions.get(id);
                if (e != null && alive(e.getDeleted())) {
                    setField(e, "deleted", id);
                    n++;
                }
            }
            return n;
        }
    };

    private final SoarNodeRunMapper nodeRunMapper = new SoarNodeRunMapper() {
        @Override
        public List<SoarNodeRun> listByExecution(Long executionId, int limit) {
            return nodeRuns.values().stream()
                    .filter(r -> alive(r.getDeleted()) && Objects.equals(executionId, r.getExecutionId()))
                    .sorted(Comparator.comparing((SoarNodeRun r) -> r.getCreateTime(),
                            Comparator.nullsLast(Comparator.naturalOrder())).thenComparing(SoarNodeRun::getId))
                    .limit(limit).map(InMemorySoarStore::copyOf).collect(Collectors.toList());
        }

        @Override
        public SoarNodeRun selectLatestByStatus(Long executionId, String nodeKey, String status) {
            return nodeRuns.values().stream()
                    .filter(r -> alive(r.getDeleted()) && Objects.equals(executionId, r.getExecutionId())
                            && Objects.equals(nodeKey, r.getNodeKey()) && Objects.equals(status, r.getStatus()))
                    .max(Comparator.comparing(SoarNodeRun::getId)).map(InMemorySoarStore::copyOf).orElse(null);
        }

        @Override
        public SoarNodeRun selectLatest(Long executionId, String nodeKey) {
            return nodeRuns.values().stream()
                    .filter(r -> alive(r.getDeleted()) && Objects.equals(executionId, r.getExecutionId())
                            && Objects.equals(nodeKey, r.getNodeKey()))
                    .max(Comparator.comparing(SoarNodeRun::getId)).map(InMemorySoarStore::copyOf).orElse(null);
        }

        @Override
        public List<SoarNodeRun> listByExecutionAndKey(Long executionId, String nodeKey) {
            return nodeRuns.values().stream()
                    .filter(r -> alive(r.getDeleted()) && Objects.equals(executionId, r.getExecutionId())
                            && Objects.equals(nodeKey, r.getNodeKey()))
                    .sorted(Comparator.comparing(SoarNodeRun::getId)).map(InMemorySoarStore::copyOf)
                    .collect(Collectors.toList());
        }

        @Override
        public int insert(SoarNodeRun e) {
            nodeRunInsertCount++;
            prepareInsert(e);
            nodeRuns.put(e.getId(), copyOf(e));
            return 1;
        }

        @Override
        public int updateById(SoarNodeRun patch) {
            SoarNodeRun cur = nodeRuns.get(patch.getId());
            if (cur == null || !alive(cur.getDeleted())) return 0;
            mergeNonNull(patch, cur);
            return 1;
        }

        @Override
        public SoarNodeRun selectById(Serializable id) {
            SoarNodeRun r = id == null ? null : nodeRuns.get(((Number) id).longValue());
            return r != null && alive(r.getDeleted()) ? copyOf(r) : null;
        }

        @Override
        public int deleteById(Serializable id) {
            SoarNodeRun r = id == null ? null : nodeRuns.get(((Number) id).longValue());
            if (r == null) return 0;
            setField(r, "deleted", ((Number) id).longValue());
            return 1;
        }

        @Override
        public List<SoarNodeRun> selectBatchIds(Collection<? extends Serializable> idList) {
            List<SoarNodeRun> out = new ArrayList<>();
            for (Serializable id : idList) {
                SoarNodeRun r = selectById(id);
                if (r != null) out.add(r);
            }
            return out;
        }

        @Override
        public int logicalDeleteByExecutionIds(List<Long> executionIds) {
            if (executionIds == null || executionIds.isEmpty()) return 0;
            Set<Long> set = new HashSet<>(executionIds);
            int n = 0;
            for (SoarNodeRun r : nodeRuns.values()) {
                if (alive(r.getDeleted()) && r.getExecutionId() != null && set.contains(r.getExecutionId())) {
                    setField(r, "deleted", r.getId());
                    n++;
                }
            }
            return n;
        }
    };

    private final SoarApprovalMapper approvalMapper = new SoarApprovalMapper() {
        private boolean approvalScoped(SoarApproval a, com.audit.security.DataScopeHelper.Scope scope) {
            if (scope == null) return true;
            if ("SELF".equals(scope.mode())) return Objects.equals(scope.username(), a.getRequestedBy());
            return scope.showUnassigned();
        }

        @Override
        public List<SoarApproval> page(String status, Long executionId, long offset, long limit,
                                       com.audit.security.DataScopeHelper.Scope scope) {
            List<SoarApproval> list = approvals.values().stream()
                    .filter(a -> alive(a.getDeleted()))
                    .filter(a -> approvalScoped(a, scope))
                    .filter(a -> status == null || status.equals(a.getStatus()))
                    .filter(a -> executionId == null || executionId.equals(a.getExecutionId()))
                    .map(InMemorySoarStore::copyOf)
                    .sorted(Comparator.comparing((SoarApproval a) -> a.getCreateTime(),
                            Comparator.nullsLast(Comparator.reverseOrder()))
                            .thenComparing(a -> a.getId(), Comparator.reverseOrder()))
                    .collect(Collectors.toList());
            int from = (int) Math.min(list.size(), Math.max(0, offset));
            int to = (int) Math.min(list.size(), Math.max(0, offset) + Math.max(0, limit));
            return new ArrayList<>(list.subList(from, to));
        }

        @Override
        public long countPage(String status, Long executionId, com.audit.security.DataScopeHelper.Scope scope) {
            return approvals.values().stream().filter(a -> alive(a.getDeleted()))
                    .filter(a -> approvalScoped(a, scope))
                    .filter(a -> status == null || status.equals(a.getStatus()))
                    .filter(a -> executionId == null || executionId.equals(a.getExecutionId())).count();
        }

        @Override
        public List<SoarApproval> selectExpired(LocalDateTime now, int limit) {
            return approvals.values().stream()
                    .filter(a -> alive(a.getDeleted()) && SoarApproval.STATUS_PENDING.equals(a.getStatus())
                            && a.getExpireTime() != null && !a.getExpireTime().isAfter(now))
                    .sorted(Comparator.comparing(SoarApproval::getExpireTime)).limit(limit)
                    .map(InMemorySoarStore::copyOf).collect(Collectors.toList());
        }

        @Override
        public SoarApproval selectPending(Long executionId, String nodeKey) {
            return approvals.values().stream()
                    .filter(a -> alive(a.getDeleted()) && SoarApproval.STATUS_PENDING.equals(a.getStatus())
                            && Objects.equals(executionId, a.getExecutionId())
                            && Objects.equals(nodeKey, a.getNodeKey()))
                    .max(Comparator.comparing(SoarApproval::getId)).map(InMemorySoarStore::copyOf).orElse(null);
        }

        @Override
        public long countPending() {
            return approvals.values().stream()
                    .filter(a -> alive(a.getDeleted()) && SoarApproval.STATUS_PENDING.equals(a.getStatus())).count();
        }

        @Override
        public List<SoarApproval> selectPendingWithDeadline(int limit) {
            return approvals.values().stream()
                    .filter(a -> alive(a.getDeleted()) && SoarApproval.STATUS_PENDING.equals(a.getStatus())
                            && a.getExpireTime() != null)
                    .sorted(Comparator.comparing(SoarApproval::getExpireTime)).limit(limit)
                    .map(InMemorySoarStore::copyOf).collect(Collectors.toList());
        }

        @Override
        public int extendExpire(Long id, LocalDateTime expireTime, String remark, LocalDateTime expectedExpire) {
            SoarApproval a = approvals.get(id);
            if (a == null || !alive(a.getDeleted()) || !SoarApproval.STATUS_PENDING.equals(a.getStatus())) return 0;
            // 模拟 Mapper XML：CAS 期望 expire_time 与扫描时一致
            if (expectedExpire == null || !expectedExpire.equals(a.getExpireTime())) return 0;
            a.setExpireTime(expireTime);
            a.setDecideRemark((a.getDecideRemark() == null ? "" : a.getDecideRemark()) + remark);
            return 1;
        }

        @Override
        public List<Map<String, Object>> statusStats(LocalDateTime from) {
            Map<String, Long> counts = new LinkedHashMap<>();
            for (SoarApproval a : approvals.values()) {
                if (!alive(a.getDeleted())) continue;
                if (from != null && (a.getCreateTime() == null || a.getCreateTime().isBefore(from))) continue;
                counts.merge(a.getStatus(), 1L, Long::sum);
            }
            List<Map<String, Object>> out = new ArrayList<>();
            for (Map.Entry<String, Long> en : counts.entrySet()) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("status", en.getKey());
                row.put("total", en.getValue());
                out.add(row);
            }
            return out;
        }

        @Override
        public int insert(SoarApproval e) {
            prepareInsert(e);
            approvals.put(e.getId(), copyOf(e));
            return 1;
        }

        @Override
        public int updateById(SoarApproval patch) {
            SoarApproval cur = approvals.get(patch.getId());
            // 模拟 Mapper XML：WHERE id AND deleted=0 AND status='PENDING'
            if (cur == null || !alive(cur.getDeleted()) || !SoarApproval.STATUS_PENDING.equals(cur.getStatus())) {
                return 0;
            }
            mergeNonNull(patch, cur);
            return 1;
        }

        @Override
        public SoarApproval selectById(Serializable id) {
            SoarApproval a = id == null ? null : approvals.get(((Number) id).longValue());
            return a != null && alive(a.getDeleted()) ? copyOf(a) : null;
        }

        @Override
        public int deleteById(Serializable id) {
            SoarApproval a = id == null ? null : approvals.get(((Number) id).longValue());
            if (a == null) return 0;
            setField(a, "deleted", ((Number) id).longValue());
            return 1;
        }

        @Override
        public List<SoarApproval> selectBatchIds(Collection<? extends Serializable> idList) {
            List<SoarApproval> out = new ArrayList<>();
            for (Serializable id : idList) {
                SoarApproval a = selectById(id);
                if (a != null) out.add(a);
            }
            return out;
        }

        @Override
        public int logicalDeleteByExecutionIds(List<Long> executionIds) {
            if (executionIds == null || executionIds.isEmpty()) return 0;
            Set<Long> set = new HashSet<>(executionIds);
            int n = 0;
            for (SoarApproval a : approvals.values()) {
                if (alive(a.getDeleted()) && a.getExecutionId() != null && set.contains(a.getExecutionId())) {
                    setField(a, "deleted", a.getId());
                    n++;
                }
            }
            return n;
        }
    };

    public SoarPlaybookMapper playbookMapper() {
        return playbookMapper;
    }

    public SoarExecutionMapper executionMapper() {
        return executionMapper;
    }

    public SoarNodeRunMapper nodeRunMapper() {
        return nodeRunMapper;
    }

    public SoarApprovalMapper approvalMapper() {
        return approvalMapper;
    }

    // ==================== 反射工具（模拟 MyBatis 动态 SQL 语义） ====================

    private static boolean alive(Long deleted) {
        return deleted == null || deleted == 0L;
    }

    private static void prepareInsert(Object e) {
        LocalDateTime now = LocalDateTime.now();
        if (getField(e, "id") == null) setField(e, "id", IdGen.nextId());
        if (getField(e, "createTime") == null) setField(e, "createTime", now);
        if (getField(e, "updateTime") == null) setField(e, "updateTime", now);
        if (getField(e, "deleted") == null) setField(e, "deleted", 0L);
    }

    private static void mergeNonNull(Object patch, Object target) {
        for (Field f : patch.getClass().getDeclaredFields()) {
            if (Modifier.isStatic(f.getModifiers())) continue;
            String n = f.getName();
            if ("id".equals(n) || "deleted".equals(n) || "createTime".equals(n) || "updateTime".equals(n)) continue;
            f.setAccessible(true);
            try {
                Object v = f.get(patch);
                if (v != null) {
                    Field tf = target.getClass().getDeclaredField(n);
                    tf.setAccessible(true);
                    tf.set(target, v);
                }
            } catch (Exception ex) {
                throw new IllegalStateException(ex);
            }
        }
    }

    private static Object getField(Object o, String name) {
        try {
            Field f = o.getClass().getDeclaredField(name);
            f.setAccessible(true);
            return f.get(o);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static void setField(Object o, String name, Object v) {
        try {
            Field f = o.getClass().getDeclaredField(name);
            f.setAccessible(true);
            f.set(o, v);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @SuppressWarnings("unchecked")
    public static <T> T copyOf(T src) {
        try {
            T dst = (T) src.getClass().getDeclaredConstructor().newInstance();
            for (Field f : src.getClass().getDeclaredFields()) {
                if (Modifier.isStatic(f.getModifiers())) continue;
                f.setAccessible(true);
                f.set(dst, f.get(src));
            }
            return dst;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
