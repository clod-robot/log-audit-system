package com.audit.soar.action;

import com.audit.collector.cloud.CloudSecretCipher;
import com.audit.common.SecretJsonMasker;
import com.audit.entity.ResponseAction;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

/**
 * SOAR 动作目录密钥保护（审查项 V1）。
 *
 * <p>与通知渠道（NotificationController + SecretJsonMasker + CloudSecretCipher）同口径：</p>
 * <ul>
 *   <li>落库：{@code authToken}、{@code headersJson} 一律 AES-GCM 加密（密文带 {@code gcm:} 前缀）；</li>
 *   <li>出参：接口返回前脱敏为 {@code ******}，绝不回传密文或明文；</li>
 *   <li>更新：前端回传占位值或空值时回填旧值，避免编辑其他字段把密钥覆盖成星号；</li>
 *   <li>存量迁移：历史明文在首次保存时顺带迁移为密文；</li>
 *   <li>执行：引擎/联动编排取到动作后先解密再使用；解密失败（密钥轮换/缺失/密文损坏）记 warn 并按"未配置"处理（置 null），绝不把密文当明文发出去。</li>
 * </ul>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class ActionSecretService {

    private static final String PREFIX = "gcm:";

    private final CloudSecretCipher cipher;

    /**
     * 加密落库 authToken：占位值/空白沿用旧值（历史明文顺带迁移为密文），其余加密。
     *
     * @param oldStored 库中旧值（密文或历史明文）
     * @param incoming  前端提交值（可能是明文、空串或占位 ******）
     */
    public String tokenForSave(String oldStored, String incoming) {
        if (incoming == null || incoming.isBlank()
                || SecretJsonMasker.MASK.equals(incoming.trim())) {
            if (oldStored != null && !oldStored.isBlank() && !oldStored.startsWith(PREFIX)) {
                // 存量明文：借本次保存迁移为密文；加密失败直接抛出由调用方返回 500（不继续明文落库）
                log.info("SOAR 动作 authToken 由历史明文迁移为密文");
                return cipher.encrypt(oldStored.trim());
            }
            return oldStored;
        }
        return cipher.encrypt(incoming.trim());
    }

    /**
     * 合并并加密落库 headersJson：占位密钥按键回填旧明文后再整体加密。
     *
     * @param oldStored 库中旧值（密文或历史明文）
     * @param incoming  前端提交的 headersJson（可能是脱敏后的 JSON）
     */
    public String headersForSave(String oldStored, String incoming) {
        String oldPlain = oldStored == null || oldStored.isBlank() ? null : cipher.decrypt(oldStored);
        String merged = SecretJsonMasker.mergeSecrets(oldPlain, incoming);
        if (merged == null || merged.isBlank()) {
            return merged;
        }
        return cipher.encrypt(merged);
    }

    /** 接口返回前脱敏（原地修改，仅用于即将序列化返回前端的对象） */
    public void maskInPlace(ResponseAction a) {
        if (a == null) {
            return;
        }
        if (a.getAuthToken() != null && !a.getAuthToken().isEmpty()) {
            a.setAuthToken(SecretJsonMasker.MASK);
        }
        String h = a.getHeadersJson();
        if (h != null && !h.isBlank()) {
            try {
                a.setHeadersJson(SecretJsonMasker.mask(cipher.decrypt(h)));
            } catch (Exception e) {
                // 解密失败（密钥轮换/缺失）时不向调用方泄露密文
                log.warn("SOAR 动作 headersJson 解密失败，按未配置脱敏返回: {}", e.toString());
                a.setHeadersJson(SecretJsonMasker.MASK);
            }
        }
    }

    /** 执行前解密（原地修改，仅用于刚从库中取出的实体）；历史明文原样保留，解密失败按未配置处理 */
    public void decryptForUse(ResponseAction a) {
        if (a == null) {
            return;
        }
        a.setAuthToken(decryptOrNull(a.getAuthToken(), "authToken", a.getId()));
        a.setHeadersJson(decryptOrNull(a.getHeadersJson(), "headersJson", a.getId()));
    }

    /** 执行前解密 ActionDef（目录引用与内联 config 兜底：只解带密文前缀的值，解密失败按未配置处理） */
    public void decryptForUse(ActionDef def) {
        if (def == null) {
            return;
        }
        if (def.authToken != null && def.authToken.startsWith(PREFIX)) {
            def.authToken = decryptOrNull(def.authToken, "authToken", def.actionId);
        }
        if (def.headersJson != null && def.headersJson.startsWith(PREFIX)) {
            def.headersJson = decryptOrNull(def.headersJson, "headersJson", def.actionId);
        }
    }

    private String decryptOrNull(String stored, String field, Long actionId) {
        if (stored == null || stored.isEmpty()) {
            return stored;
        }
        if (!stored.startsWith(PREFIX)) {
            return stored;
        }
        try {
            return cipher.decrypt(stored);
        } catch (Exception e) {
            log.warn("SOAR 动作密钥解密失败，按未配置处理 actionId={} field={}: {}", actionId, field, e.toString());
            return null;
        }
    }
}
