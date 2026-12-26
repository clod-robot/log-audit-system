package com.audit.threatintel;

import com.audit.collector.cloud.CloudSecretCipher;
import com.audit.entity.ThreatFeed;
import com.audit.mapper.ThreatFeedMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

/**
 * SEC-02：情报源鉴权头（authHeader）加密存储、接口脱敏与存量明文迁移。
 *
 * <p>复用 {@link CloudSecretCipher} 的 AES-256-GCM 方案（{@code gcm:} 前缀）。
 * 接口列表永远不返回明文，仅返回占位符 {@value #MASK}；更新时收到空值或占位符保留原密文。
 * 存量明文在读取/保存时迁移为密文；无法解密的按未配置处理并告警，绝不静默当成功。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class ThreatFeedSecretService {

    public static final String MASK = "******";
    private static final String PREFIX = "gcm:";

    private final CloudSecretCipher cipher;
    private final ThreatFeedMapper feedMapper;

    /** 接口脱敏：有值统一返回占位符，不暴露任何可逆信息 */
    public String mask(String stored) {
        if (stored == null || stored.isBlank()) {
            return null;
        }
        return MASK;
    }

    /** 是否为占位回填（空值或掩码） */
    public boolean isPlaceholder(String input) {
        return input == null || input.isBlank() || MASK.equals(input.trim());
    }

    /** 是否已加密存储 */
    public boolean isEncrypted(String stored) {
        return stored != null && stored.startsWith(PREFIX);
    }

    /**
     * 保存时计算最终落库值：收到占位/空值保留旧值（更新场景），否则加密。
     *
     * @param input        请求传入的 authHeader
     * @param existing     数据库中已有的密文/明文（新增时为 null）
     */
    public String sealForSave(String input, String existing) {
        if (isPlaceholder(input)) {
            return existing;
        }
        String plain = input.trim();
        return cipher.encrypt(plain);
    }

    /**
     * 读取使用时解密；存量明文原样返回（调用方在读取路径负责迁移）；解密失败按未配置处理并告警。
     */
    public String reveal(String stored) {
        if (stored == null || stored.isBlank()) {
            return "";
        }
        if (!isEncrypted(stored)) {
            // 存量明文：兼容读取，不落日志
            return stored;
        }
        try {
            return cipher.decrypt(stored);
        } catch (Exception e) {
            log.warn("情报源鉴权头解密失败，按未配置处理: {}", e.getMessage());
            return "";
        }
    }

    /**
     * 存量明文迁移：读取到未加密的 authHeader 时加密回写。
     * 迁移失败不回滚业务读取，但必须告警。
     */
    public void migrateIfPlaintext(ThreatFeed feed) {
        if (feed == null || feed.getAuthHeader() == null || feed.getAuthHeader().isBlank()) {
            return;
        }
        if (isEncrypted(feed.getAuthHeader())) {
            return;
        }
        try {
            String encrypted = cipher.encrypt(feed.getAuthHeader());
            ThreatFeed patch = new ThreatFeed();
            patch.setId(feed.getId());
            patch.setAuthHeader(encrypted);
            feedMapper.updateById(patch);
            feed.setAuthHeader(encrypted);
            log.info("情报源 {} 鉴权头已从存量明文迁移为密文", feed.getFeedCode());
        } catch (Exception e) {
            log.warn("情报源 {} 鉴权头明文迁移失败: {}", feed.getFeedCode(), e.getMessage());
        }
    }
}
