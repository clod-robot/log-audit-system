package com.audit.collector.cloud;

import com.audit.collector.entity.CloudAccount;
import com.audit.collector.mapper.CloudAccountMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 云账号服务：密钥加密存储、脱敏回显、凭证解密与状态维护。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CloudAccountService {

    private final CloudAccountMapper accountMapper;
    private final CloudSecretCipher cipher;

    /** 保存（新增/更新）：密钥加密，未填写则保留原值 */
    public CloudAccount save(CloudAccount account) {
        if (account.getId() == null) {
            if (account.getAccessKeySecret() == null || account.getAccessKeySecret().isBlank()) {
                throw new IllegalArgumentException("新增云账号必须填写 AccessKeySecret");
            }
            account.setAccessKeySecret(cipher.encrypt(account.getAccessKeySecret()));
            account.setEnabled(account.getEnabled() == null ? 1 : account.getEnabled());
            account.setStatus(1);
            accountMapper.insert(account);
        } else {
            CloudAccount existing = accountMapper.selectById(account.getId());
            if (existing == null) {
                throw new IllegalArgumentException("云账号不存在");
            }
            String inputSecret = account.getAccessKeySecret();
            if (inputSecret == null || inputSecret.isBlank() || isMasked(inputSecret)) {
                account.setAccessKeySecret(existing.getAccessKeySecret());
            } else {
                account.setAccessKeySecret(cipher.encrypt(inputSecret));
            }
            accountMapper.updateById(account);
        }
        return mask(accountMapper.selectById(account.getId()));
    }

    /** 列表/详情脱敏（不返回密钥） */
    public List<CloudAccount> listMasked() {
        List<CloudAccount> list = accountMapper.selectAllOrderByCreateTimeDesc();
        list.forEach(this::mask);
        return list;
    }

    public CloudAccount mask(CloudAccount a) {
        if (a != null) {
            a.setAccessKeySecret(a.getAccessKeySecret() == null || a.getAccessKeySecret().isEmpty() ? null : "******");
        }
        return a;
    }

    /** 供采集/发现使用：返回解密后的凭证副本 */
    public CloudAccount loadForUse(Long id) {
        CloudAccount a = accountMapper.selectById(id);
        if (a == null) {
            throw new IllegalArgumentException("云账号不存在: " + id);
        }
        if (a.getEnabled() != null && a.getEnabled() == 0) {
            throw new IllegalStateException("云账号已停用: " + a.getAccountName());
        }
        a.setAccessKeySecret(cipher.decrypt(a.getAccessKeySecret()));
        return a;
    }

    public void markStatus(Long id, boolean ok, String error) {
        try {
            CloudAccount a = new CloudAccount();
            a.setId(id);
            a.setStatus(ok ? 1 : 0);
            a.setLastError(ok ? null : truncate(error, 480));
            a.setLastSyncTime(LocalDateTime.now());
            accountMapper.updateById(a);
        } catch (Exception e) {
            log.debug("云账号状态回写失败: {}", e.getMessage());
        }
    }

    private static boolean isMasked(String s) {
        return s != null && s.chars().allMatch(c -> c == '*');
    }

    private static String truncate(String s, int max) {
        if (s == null) {
            return null;
        }
        return s.length() > max ? s.substring(0, max) : s;
    }
}
