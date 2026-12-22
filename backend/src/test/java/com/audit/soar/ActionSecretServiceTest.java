package com.audit.soar;

import com.audit.collector.cloud.CloudSecretCipher;
import com.audit.common.SecretJsonMasker;
import com.audit.entity.ResponseAction;
import com.audit.soar.action.ActionDef;
import com.audit.soar.action.ActionSecretService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

/** V1：SOAR 动作目录密钥加密/脱敏/回填/解密（与通知渠道同口径） */
class ActionSecretServiceTest {

    private CloudSecretCipher cipher;
    private ActionSecretService svc;

    @BeforeEach
    void setUp() {
        cipher = mock(CloudSecretCipher.class);
        when(cipher.encrypt(anyString())).thenAnswer(inv -> "gcm:" + inv.getArgument(0));
        when(cipher.decrypt(anyString())).thenAnswer(inv -> {
            String v = inv.getArgument(0);
            return v != null && v.startsWith("gcm:") ? v.substring(4) : v;
        });
        svc = new ActionSecretService(cipher);
    }

    @Test
    void tokenForSaveKeepsOldOnPlaceholderOrBlankAndEncryptsNewValue() {
        assertEquals("gcm:old", svc.tokenForSave("gcm:old", null));
        assertEquals("gcm:old", svc.tokenForSave("gcm:old", "  "));
        assertEquals("gcm:old", svc.tokenForSave("gcm:old", SecretJsonMasker.MASK));
        assertEquals("gcm:old", svc.tokenForSave("gcm:old", "  " + SecretJsonMasker.MASK + " "));
        assertEquals("gcm:new-token", svc.tokenForSave("gcm:old", " new-token "));
        assertEquals("gcm:first", svc.tokenForSave(null, "first"));
        // 存量明文 + 回传占位/空值 → 借保存迁移为密文
        assertEquals("gcm:legacy-plain", svc.tokenForSave("legacy-plain", SecretJsonMasker.MASK));
        assertEquals("gcm:legacy-plain", svc.tokenForSave("legacy-plain", null));
        // 空值 + 占位 → 仍为空
        assertNull(svc.tokenForSave(null, SecretJsonMasker.MASK));
    }

    @Test
    void headersForSaveMergesMaskedSecretsWithOldPlaintextThenEncrypts() {
        String old = "gcm:{\"Authorization\":\"Bearer real\",\"X-Tenant\":\"audit\"}";
        String incoming = "{\"Authorization\":\"******\",\"X-Tenant\":\"audit2\"}";
        String saved = svc.headersForSave(old, incoming);
        assertEquals("gcm:{\"Authorization\":\"Bearer real\",\"X-Tenant\":\"audit2\"}", saved);

        // 清空/未提交 → 沿用旧明文重新加密
        assertEquals("gcm:{\"Authorization\":\"Bearer real\",\"X-Tenant\":\"audit\"}", svc.headersForSave(old, null));
        // 历史明文 + 新值 → 直接按新值加密
        assertEquals("gcm:{\"X-A\":\"1\"}", svc.headersForSave("{\"X-A\":\"0\"}", "{\"X-A\":\"1\"}"));
        assertNull(svc.headersForSave(null, null));
    }

    @Test
    void maskInPlaceHidesTokenAndHeaders() {
        ResponseAction a = new ResponseAction();
        a.setAuthToken("gcm:real-secret");
        a.setHeadersJson("gcm:{\"Authorization\":\"Bearer abc\",\"X-Tenant\":\"audit\"}");
        svc.maskInPlace(a);
        assertEquals(SecretJsonMasker.MASK, a.getAuthToken());
        assertFalse(a.getHeadersJson().contains("abc"));
        assertTrue(a.getHeadersJson().contains("******"));
        assertTrue(a.getHeadersJson().contains("X-Tenant"));
        // 空令牌保持为空
        ResponseAction b = new ResponseAction();
        b.setAuthToken("");
        svc.maskInPlace(b);
        assertEquals("", b.getAuthToken());
    }

    @Test
    void maskInPlaceNeverLeaksCiphertextWhenDecryptFails() {
        when(cipher.decrypt(anyString())).thenThrow(new IllegalStateException("缺少密钥"));
        ResponseAction a = new ResponseAction();
        a.setHeadersJson("gcm:broken");
        svc.maskInPlace(a);
        assertEquals(SecretJsonMasker.MASK, a.getHeadersJson());
    }

    @Test
    void decryptForUseHandlesCiphertextAndLegacyPlaintext() {
        ResponseAction a = new ResponseAction();
        a.setAuthToken("gcm:plain");
        a.setHeadersJson("gcm:{\"X-A\":\"1\"}");
        svc.decryptForUse(a);
        assertEquals("plain", a.getAuthToken());
        assertEquals("{\"X-A\":\"1\"}", a.getHeadersJson());

        ResponseAction legacy = new ResponseAction();
        legacy.setAuthToken("legacy-token");
        legacy.setHeadersJson("{\"X-A\":\"0\"}");
        svc.decryptForUse(legacy);
        assertEquals("legacy-token", legacy.getAuthToken());
        assertEquals("{\"X-A\":\"0\"}", legacy.getHeadersJson());

        ActionDef d = new ActionDef();
        d.authToken = "gcm:t";
        d.headersJson = "gcm:{}";
        svc.decryptForUse(d);
        assertEquals("t", d.authToken);
        assertEquals("{}", d.headersJson);
        svc.decryptForUse((ActionDef) null);
        svc.decryptForUse((ResponseAction) null);
    }

    @Test
    void decryptForUseTreatsUndecryptableCiphertextAsUnconfigured() {
        when(cipher.decrypt(anyString())).thenThrow(new IllegalStateException("缺少解密密钥"));
        ResponseAction a = new ResponseAction();
        a.setId(7L);
        a.setAuthToken("gcm:broken");
        a.setHeadersJson("{\"X-A\":\"legacy\"}");
        svc.decryptForUse(a);
        assertNull(a.getAuthToken());
        assertEquals("{\"X-A\":\"legacy\"}", a.getHeadersJson());

        ActionDef d = new ActionDef();
        d.authToken = "gcm:broken";
        d.headersJson = "gcm:broken";
        svc.decryptForUse(d);
        assertNull(d.authToken);
        assertNull(d.headersJson);
    }
}
