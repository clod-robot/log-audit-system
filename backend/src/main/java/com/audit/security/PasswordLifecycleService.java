package com.audit.security;

import com.audit.entity.SysUser;
import com.audit.gov.PasswordPolicyService;
import com.audit.mapper.SysUserMapper;
import com.audit.mapper.SysUserPasswordHistoryMapper;
import com.audit.mybatis.IdGen;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 密码生命周期（等保三级「身份鉴别」a 项：定期更换 + 不得复用历史密码）。
 *
 * <p>职责：
 * <ul>
 *   <li>判定是否必须改密：管理员/系统标记 mustChange，或超过策略 expireDays 未更换；</li>
 *   <li>自助改密：校验原密码、策略、历史密码（BCrypt 逐条比对），写入历史并吊销该用户全部旧令牌；</li>
 *   <li>管理员重置密码 / 停用账号时同步吊销该用户全部会话。</li>
 * </ul>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class PasswordLifecycleService {

    private final SysUserMapper userMapper;
    private final SysUserPasswordHistoryMapper historyMapper;
    private final PasswordPolicyService passwordPolicy;
    private final BCryptPasswordEncoder encoder;
    private final TokenBlacklistService tokenBlacklistService;

    /** 管理员新建用户 / 重置密码时的标记：下次登录必须修改密码 */
    public void markMustChange(SysUser user) {
        user.setPasswordMustChange(1);
        user.setPasswordUpdateTime(LocalDateTime.now());
    }

    /** 是否需要强制修改密码（管理员要求，或密码已过期） */
    public boolean mustChangePassword(SysUser user) {
        if (user == null) {
            return false;
        }
        if (user.getPasswordMustChange() != null && user.getPasswordMustChange() == 1) {
            return true;
        }
        int expireDays = passwordPolicy.expireDays();
        if (expireDays <= 0) {
            return false;
        }
        LocalDateTime updated = user.getPasswordUpdateTime();
        // 存量账号可能尚无更新时间：不因空值强制锁定，待首次改密后开始计算有效期
        return updated != null && updated.plusDays(expireDays).isBefore(LocalDateTime.now());
    }

    /** 在密码变更前记录旧哈希（用于历史查重），并裁剪只保留最近 N 条 */
    public void recordHistory(Long userId, String oldHash) {
        if (userId == null || oldHash == null || oldHash.isBlank()) {
            return;
        }
        try {
            historyMapper.insert(IdGen.nextId(), userId, oldHash, LocalDateTime.now());
            int keep = Math.max(passwordPolicy.historyCount(), 1);
            historyMapper.trim(userId, keep);
        } catch (Exception e) {
            // 记录历史失败不阻断改密主流程，但需留痕便于排查
            log.warn("写入密码历史失败（user={}）: {}", userId, e.getMessage());
        }
    }

    /** 吊销该用户全部已签发令牌（改密/重置密码/停用账号后调用） */
    public void revokeSessions(String username, String reason) {
        tokenBlacklistService.revokeAllSessions(username, reason);
    }

    /**
     * 修改密码。
     *
     * @param username    用户名
     * @param oldPassword 原密码（verifyOld=true 时必填）
     * @param newPassword 新密码
     * @param verifyOld   是否需要校验原密码（自助改密 true；已通过密码登录的强制改密流程 false）
     * @return 错误描述；成功返回 null（成功后该用户全部旧令牌已被吊销）
     */
    @Transactional(rollbackFor = Exception.class)
    public String changePassword(String username, String oldPassword, String newPassword, boolean verifyOld) {
        SysUser user = userMapper.selectByUsername(username);
        if (user == null) {
            return "用户不存在";
        }
        if (newPassword == null || newPassword.isBlank()) {
            return "新密码不能为空";
        }
        if (newPassword.length() > 128) {
            return "新密码长度非法";
        }
        if (verifyOld && (oldPassword == null || !safeMatches(oldPassword, user.getPassword()))) {
            return "原密码错误";
        }
        if (safeMatches(newPassword, user.getPassword())) {
            return "新密码不能与原密码相同";
        }
        String policyErr = passwordPolicy.validate(newPassword);
        if (policyErr != null) {
            return policyErr;
        }
        int historyCount = passwordPolicy.historyCount();
        if (historyCount > 0) {
            List<String> recent = historyMapper.selectRecentHashes(user.getId(), historyCount);
            if (recent != null) {
                for (String hash : recent) {
                    if (safeMatches(newPassword, hash)) {
                        return "新密码不能与最近 " + historyCount + " 次使用过的密码相同";
                    }
                }
            }
        }
        String oldHash = user.getPassword();
        String newHash = encoder.encode(newPassword);
        // 先记历史再更新，事务内保证一致性
        recordHistory(user.getId(), oldHash);
        userMapper.updatePassword(user.getId(), newHash, 0, LocalDateTime.now());
        // 撤销该用户此前签发的全部令牌：改密后旧会话立即失效
        tokenBlacklistService.revokeAllSessions(username, "用户修改密码");
        log.info("用户修改密码成功，全部旧会话已吊销: {}", username);
        return null;
    }

    private boolean safeMatches(String raw, String hash) {
        if (raw == null || hash == null || hash.isBlank()) {
            return false;
        }
        try {
            return encoder.matches(raw, hash);
        } catch (RuntimeException e) {
            return false;
        }
    }
}
