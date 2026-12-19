package com.audit.notify;

import com.audit.collector.cloud.CloudSecretCipher;
import com.audit.common.PageResult;
import com.audit.common.Result;
import com.audit.common.SecretJsonMasker;
import com.audit.entity.AlertPolicy;
import com.audit.entity.NotificationChannel;
import com.audit.entity.NotificationMessage;
import com.audit.mapper.AlertPolicyMapper;
import com.audit.mapper.NotificationChannelMapper;
import com.audit.mapper.NotificationMessageMapper;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 通知中心：渠道 / 策略 / 消息中心。
 *
 * <p>安全约束：通知中心整体属于系统管理面，仅 ADMIN/SYS_ADMIN 可访问；
 * 渠道配置落库前 AES-GCM 加密，接口返回时敏感字段脱敏，编辑回传占位值时自动回填旧密钥。</p>
 */
@Slf4j
@Tag(name = "通知中心", description = "消息中心、邮件、短信、Webhook 多渠道告警通知")
@RestController
@RequestMapping("/notifications")
@RequiredArgsConstructor
public class NotificationController {

    private static final long MAX_PAGE = 200;
    private static final Set<String> CHANNEL_TYPES = Set.of("MESSAGE", "EMAIL", "SMS", "WEBHOOK");

    private final NotificationChannelMapper channelMapper;
    private final AlertPolicyMapper policyMapper;
    private final NotificationMessageMapper messageMapper;
    private final NotificationDispatcher dispatcher;
    private final CloudSecretCipher secretCipher;

    // ==================== 渠道 ====================

    @Operation(summary = "查询通知渠道（敏感配置脱敏）")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @GetMapping("/channels")
    public Result<List<NotificationChannel>> channels() {
        List<NotificationChannel> list = channelMapper.selectAllOrderByCreateTimeDesc();
        try {
            for (NotificationChannel c : list) {
                // 先解密再脱敏，绝不把密文或明文密钥直接返回前端
                c.setConfigJson(SecretJsonMasker.mask(secretCipher.decrypt(c.getConfigJson())));
            }
        } catch (Exception e) {
            log.error("读取通知渠道配置失败: {}", e.getMessage());
            return Result.fail(500, "通知渠道配置读取失败，请检查服务端加密密钥配置");
        }
        return Result.ok(list);
    }

    @Operation(summary = "保存通知渠道")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @PostMapping("/channels/save")
    public Result<Void> saveChannel(@RequestBody NotificationChannel c) {
        if (c.getChannelName() == null || c.getChannelName().isBlank()) return Result.fail(400, "渠道名称不能为空");
        if (c.getChannelName().length() > 128) return Result.fail(400, "渠道名称过长");
        if (!CHANNEL_TYPES.contains(c.getChannelType())) return Result.fail(400, "渠道类型仅支持 MESSAGE/EMAIL/SMS/WEBHOOK");
        if (c.getConfigJson() != null && c.getConfigJson().length() > 4000) return Result.fail(400, "渠道配置过长");
        try {
            if (c.getId() == null) {
                c.setEnabled(1);
                c.setConfigJson(secretCipher.encrypt(c.getConfigJson() == null ? "{}" : c.getConfigJson()));
                channelMapper.insert(c);
            } else {
                NotificationChannel old = channelMapper.selectById(c.getId());
                if (old == null) return Result.fail(404, "渠道不存在");
                String oldPlain = secretCipher.decrypt(old.getConfigJson());
                // 前端回传的 ****** 占位符回填库中旧密钥，避免编辑备注/地址时把密码覆盖成星号
                String merged = SecretJsonMasker.mergeSecrets(oldPlain, c.getConfigJson());
                NotificationChannel u = new NotificationChannel();
                u.setId(c.getId());
                u.setChannelName(c.getChannelName());
                u.setChannelType(c.getChannelType());
                u.setConfigJson(secretCipher.encrypt(merged));
                u.setRemark(c.getRemark());
                channelMapper.updateById(u);
            }
        } catch (IllegalStateException e) {
            log.error("通知渠道配置加密失败: {}", e.getMessage());
            return Result.fail(500, "通知渠道配置加密失败，请检查服务端加密密钥配置");
        }
        // 配置变更立即生效，不必等待 30s 缓存过期
        dispatcher.invalidateConfig();
        return Result.ok();
    }

    @Operation(summary = "启停通知渠道")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @PutMapping("/channels/toggle/{id}")
    public Result<Void> toggleChannel(@PathVariable Long id, @RequestParam Integer enabled) {
        if (enabled == null || (enabled != 0 && enabled != 1)) return Result.fail(400, "enabled 仅允许 0 或 1");
        if (channelMapper.selectById(id) == null) return Result.fail(404, "渠道不存在");
        NotificationChannel u = new NotificationChannel();
        u.setId(id);
        u.setEnabled(enabled);
        channelMapper.updateById(u);
        dispatcher.invalidateConfig();
        return Result.ok();
    }

    @Operation(summary = "渠道连通性测试")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @PostMapping("/channels/test/{id}")
    public Result<String> testChannel(@PathVariable Long id) {
        NotificationChannel c = channelMapper.selectById(id);
        if (c == null) return Result.fail(404, "渠道不存在");
        try {
            c.setConfigJson(secretCipher.decrypt(c.getConfigJson()));
        } catch (Exception e) {
            log.error("通知渠道配置解密失败: {}", e.getMessage());
            return Result.fail(500, "通知渠道配置解密失败，请检查服务端加密密钥配置");
        }
        return Result.ok(dispatcher.testChannel(c));
    }

    // ==================== 策略 ====================

    @Operation(summary = "查询告警策略")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @GetMapping("/policies")
    public Result<List<AlertPolicy>> policies() {
        return Result.ok(policyMapper.selectAllOrderByCreateTimeDesc());
    }

    @Operation(summary = "保存告警策略")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @PostMapping("/policies/save")
    public Result<Void> savePolicy(@RequestBody AlertPolicy p) {
        if (p.getPolicyName() == null || p.getPolicyName().isBlank()) return Result.fail(400, "策略名称不能为空");
        if (p.getPolicyName().length() > 128) return Result.fail(400, "策略名称过长");
        if (p.getMinLevel() == null || p.getMinLevel() < 1 || p.getMinLevel() > 5) return Result.fail(400, "最低等级必须为 1-5");
        if (p.getChannelTypes() != null && !p.getChannelTypes().isBlank()) {
            for (String t : p.getChannelTypes().split(",")) {
                if (!CHANNEL_TYPES.contains(t.trim())) return Result.fail(400, "渠道类型非法: " + t);
            }
        }
        if (p.getRecipients() != null && p.getRecipients().length() > 1000) return Result.fail(400, "接收人过长");
        if (p.getId() == null) {
            p.setEnabled(1);
            policyMapper.insert(p);
        } else {
            if (policyMapper.selectById(p.getId()) == null) return Result.fail(404, "策略不存在");
            AlertPolicy u = new AlertPolicy();
            u.setId(p.getId());
            u.setPolicyName(p.getPolicyName());
            u.setMinLevel(p.getMinLevel());
            u.setAlertType(p.getAlertType());
            u.setChannelTypes(p.getChannelTypes());
            u.setRecipients(p.getRecipients());
            u.setRemark(p.getRemark());
            policyMapper.updateById(u);
        }
        dispatcher.invalidateConfig();
        return Result.ok();
    }

    @Operation(summary = "启停告警策略")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @PutMapping("/policies/toggle/{id}")
    public Result<Void> togglePolicy(@PathVariable Long id, @RequestParam Integer enabled) {
        if (enabled == null || (enabled != 0 && enabled != 1)) return Result.fail(400, "enabled 仅允许 0 或 1");
        if (policyMapper.selectById(id) == null) return Result.fail(404, "策略不存在");
        AlertPolicy u = new AlertPolicy();
        u.setId(id);
        u.setEnabled(enabled);
        policyMapper.updateById(u);
        dispatcher.invalidateConfig();
        return Result.ok();
    }

    // ==================== 消息中心 ====================

    @Operation(summary = "消息中心分页")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @GetMapping("/messages")
    public Result<PageResult<NotificationMessage>> messages(@RequestParam(defaultValue = "1") long page,
                                                            @RequestParam(defaultValue = "20") long size,
                                                            @RequestParam(required = false) Integer status,
                                                            @RequestParam(required = false) Integer minLevel,
                                                            @RequestParam(required = false) String keyword) {
        long safePage = Math.max(1, page);
        long safeSize = Math.max(1, Math.min(size, MAX_PAGE));
        long offset = Math.max(0, (safePage - 1) * safeSize);
        Integer st = (status != null && (status == 0 || status == 1)) ? status : null;
        Integer lv = (minLevel != null && minLevel >= 1 && minLevel <= 5) ? minLevel : null;
        String kw = keyword == null || keyword.isBlank() ? null
                : (keyword.length() > 64 ? keyword.substring(0, 64) : keyword);
        long total = messageMapper.countSearch(st, lv, kw);
        List<NotificationMessage> records = total == 0
                ? List.of()
                : messageMapper.searchPage(st, lv, kw, offset, safeSize);
        return Result.ok(PageResult.of(records, total, safePage, safeSize));
    }

    @Operation(summary = "标记已读")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @PutMapping("/messages/read/{id}")
    public Result<Void> markRead(@PathVariable Long id) {
        if (messageMapper.selectById(id) == null) return Result.fail(404, "消息不存在");
        NotificationMessage m = new NotificationMessage();
        m.setId(id);
        m.setStatus(1);
        messageMapper.updateById(m);
        return Result.ok();
    }

    @Operation(summary = "全部标记已读")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @PutMapping("/messages/read-all")
    public Result<Integer> markAllRead() {
        return Result.ok(messageMapper.markAllRead());
    }

    @Operation(summary = "通知统计")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @GetMapping("/summary")
    public Result<Map<String, Object>> summary() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("channels", channelMapper.countAll());
        m.put("policies", policyMapper.countAll());
        m.put("unread", messageMapper.countUnread());
        m.put("messages", messageMapper.countAll());
        return Result.ok(m);
    }
}
