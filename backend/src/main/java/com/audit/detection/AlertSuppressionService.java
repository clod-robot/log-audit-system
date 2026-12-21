package com.audit.detection;

import com.audit.entity.AlertSuppression;
import com.audit.mapper.AlertSuppressionMapper;
import com.audit.utils.RoleGuard;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 告警抑制服务（误报治理）：按 规则 / 实体（源IP、账号、资产）+ 过期时间 抑制告警生成。
 *
 * <p>匹配走内存不可变快照（volatile 整体替换），热路径不查库；定时刷新 + 增删改后主动刷新。
 * 约束：至少填写一个限定条件（ruleId/ruleCode/sourceIp/userName/assetName），且必须设置未来的过期时间——
 * 防止一条「无条件」规则把全部告警静默掉，并且到期自动失效。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AlertSuppressionService {

    private final AlertSuppressionMapper mapper;

    /** 生效中的抑制规则快照（不保证有序） */
    private volatile List<AlertSuppression> active = List.of();

    @PostConstruct
    public void init() {
        try {
            refresh();
        } catch (Exception e) {
            log.warn("告警抑制规则初始加载失败（DB可能尚未初始化）: {}", e.getMessage());
            active = List.of();
        }
    }

    /** 定时刷新快照（默认 30 秒），过期规则在匹配时还会再校验一次时间兜底 */
    @Scheduled(fixedDelayString = "#{${audit.alert.suppression-refresh-seconds:30} * 1000}",
            initialDelayString = "#{${audit.alert.suppression-refresh-seconds:30} * 1000}")
    public void scheduledRefresh() {
        if (!RoleGuard.isWeb()) return;
        try {
            refresh();
        } catch (Exception e) {
            log.warn("告警抑制规则刷新失败: {}", e.getMessage());
        }
    }

    public int refresh() {
        List<AlertSuppression> list = mapper.selectActive(LocalDateTime.now());
        active = list == null ? List.of() : List.copyOf(list);
        return active.size();
    }

    public int activeCount() {
        return active.size();
    }

    /**
     * 判断一条待生成告警是否被抑制。命中时累计抑制次数（失败不影响返回）。
     *
     * @param ruleId    告警的规则ID（IOC 告警为 null）
     * @param ruleCode  告警的规则编码（内置规则编码 / IOC-类型）
     * @param sourceIp  告警源IP
     * @param userName  告警账号
     * @param assetName 告警资产
     */
    public boolean isSuppressed(Long ruleId, String ruleCode, String sourceIp, String userName, String assetName) {
        List<AlertSuppression> snapshot = active;
        if (snapshot.isEmpty()) return false;
        LocalDateTime now = LocalDateTime.now();
        for (AlertSuppression s : snapshot) {
            if (s == null || s.getEnabled() == null || s.getEnabled() != 1) continue;
            if (s.getExpireTime() == null || !s.getExpireTime().isAfter(now)) continue;
            if (s.getRuleId() != null && !s.getRuleId().equals(ruleId)) continue;
            if (notBlank(s.getRuleCode()) && !s.getRuleCode().trim().equals(ruleCode)) continue;
            if (notBlank(s.getSourceIp()) && !s.getSourceIp().trim().equals(sourceIp)) continue;
            if (notBlank(s.getUserName()) && !s.getUserName().trim().equals(userName)) continue;
            if (notBlank(s.getAssetName()) && !s.getAssetName().trim().equals(assetName)) continue;
            if (s.getId() != null) {
                try {
                    mapper.incrementSuppressed(s.getId());
                } catch (Exception e) {
                    log.debug("累计抑制次数失败 id={}: {}", s.getId(), e.getMessage());
                }
            }
            return true;
        }
        return false;
    }

    // ==================== 管理接口 ====================

    public List<AlertSuppression> list(Integer enabled) {
        return mapper.listAll(enabled);
    }

    public AlertSuppression get(Long id) {
        return id == null ? null : mapper.selectById(id);
    }

    public AlertSuppression create(AlertSuppression in, String operator) {
        AlertSuppression s = normalizeAndValidate(in, true);
        s.setId(null);
        s.setEnabled(s.getEnabled() == null ? 1 : s.getEnabled());
        s.setCreatedBy(operator);
        s.setSuppressedCount(0L);
        s.setDeleted(0L);
        mapper.insert(s);
        refresh();
        return s;
    }

    public AlertSuppression update(Long id, AlertSuppression in, String operator) {
        AlertSuppression existing = mapper.selectById(id);
        if (existing == null) {
            return null;
        }
        AlertSuppression s = normalizeAndValidate(in, true);
        s.setId(id);
        mapper.updateById(s);
        refresh();
        return s;
    }

    public boolean toggle(Long id, boolean enable) {
        if (mapper.selectById(id) == null) return false;
        AlertSuppression s = new AlertSuppression();
        s.setId(id);
        s.setEnabled(enable ? 1 : 0);
        mapper.updateById(s);
        refresh();
        return true;
    }

    public boolean delete(Long id) {
        if (mapper.selectById(id) == null) return false;
        mapper.deleteById(id);
        refresh();
        return true;
    }

    /** 规范化并校验：至少一个限定条件 + 未来过期时间 + 长度约束 */
    static AlertSuppression normalizeAndValidate(AlertSuppression in, boolean requireFutureExpire) {
        if (in == null) throw new IllegalArgumentException("抑制规则不能为空");
        AlertSuppression s = new AlertSuppression();
        s.setName(cut(in.getName(), 128));
        if (s.getName() == null) throw new IllegalArgumentException("抑制规则名称不能为空且不超过 128 字符");
        s.setRuleId(in.getRuleId());
        s.setRuleCode(cut(in.getRuleCode(), 64));
        s.setSourceIp(cut(in.getSourceIp(), 64));
        s.setUserName(cut(in.getUserName(), 64));
        s.setAssetName(cut(in.getAssetName(), 128));
        s.setReason(cut(in.getReason(), 500));
        if (in.getExpireTime() == null) {
            throw new IllegalArgumentException("必须设置过期时间");
        }
        if (requireFutureExpire && !in.getExpireTime().isAfter(LocalDateTime.now())) {
            throw new IllegalArgumentException("过期时间必须晚于当前时间");
        }
        s.setExpireTime(in.getExpireTime());
        if (in.getEnabled() != null) {
            if (in.getEnabled() != 0 && in.getEnabled() != 1) {
                throw new IllegalArgumentException("enabled 仅允许 0 或 1");
            }
            s.setEnabled(in.getEnabled());
        }
        if (s.getRuleId() == null && s.getRuleCode() == null && s.getSourceIp() == null
                && s.getUserName() == null && s.getAssetName() == null) {
            throw new IllegalArgumentException("至少填写一个限定条件（规则 / 源IP / 账号 / 资产），禁止无条件全量抑制");
        }
        return s;
    }

    private static boolean notBlank(String s) {
        return s != null && !s.isBlank();
    }

    private static String cut(String s, int max) {
        if (s == null) return null;
        String t = s.trim();
        if (t.isEmpty()) return null;
        return t.length() > max ? t.substring(0, max) : t;
    }
}
