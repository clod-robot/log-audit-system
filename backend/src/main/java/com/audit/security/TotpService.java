package com.audit.security;

import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;

/**
 * TOTP 双因素动态口令服务（等保三级「身份鉴别」密码技术因子）。
 *
 * <p>实现 RFC 6238：HMAC-SHA1 / 30 秒步长 / 6 位动态码，第三方验证器
 * （Google Authenticator、Microsoft Authenticator、1Password 等）通用。
 * 纯 JDK 实现，不引入额外依赖，便于离线构建与单元测试。</p>
 *
 * <p>安全要点：
 * <ul>
 *   <li>密钥 160bit CSPRNG 随机生成，Base32 编码供验证器扫码</li>
 *   <li>校验允许 ±1 时间步（±30s）时钟漂移，防止临界时刻误拒</li>
 *   <li>动态码比较用 MessageDigest.isEqual 常量时间比较，防时序侧信道</li>
 *   <li>每个动态码一次性：通过 {@link #consume(String, int, long)} 记录已用时间步，防重放</li>
 *   <li>恢复码为一次性高熵随机串，仅存 SHA-256 摘要，用后即从集合移除</li>
 * </ul>
 */
@Service
public class TotpService {

    /** 时间步长（秒），RFC 6238 推荐 30 */
    public static final int STEP_SECONDS = 30;
    /** 动态码位数 */
    public static final int CODE_DIGITS = 6;
    /** 允许的时间漂移步数（±1 → 容忍 ±30 秒时钟偏差） */
    public static final int WINDOW = 1;
    /** 密钥字节数 160bit（SHA1 输出等长） */
    private static final int SECRET_BYTES = 20;
    /** 恢复码数量 */
    public static final int RECOVERY_CODE_COUNT = 10;

    private static final SecureRandom RNG = new SecureRandom();
    private static final char[] BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".toCharArray();

    /** 生成 Base32 密钥（160bit） */
    public String generateSecret() {
        byte[] buf = new byte[SECRET_BYTES];
        RNG.nextBytes(buf);
        return base32Encode(buf);
    }

    /** 生成一次性恢复码集合（明文），调用方仅应把每条的 SHA-256 摘要持久化 */
    public Set<String> generateRecoveryCodes() {
        Set<String> codes = new HashSet<>();
        while (codes.size() < RECOVERY_CODE_COUNT) {
            byte[] buf = new byte[12];
            RNG.nextBytes(buf);
            // Base32 编码 → 大写分组 XXXX-XXXX-XXXX，去掉易混淆字符由用户自行核对
            String raw = base32Encode(buf).substring(0, 12);
            codes.add(raw.substring(0, 4) + "-" + raw.substring(4, 8) + "-" + raw.substring(8, 12));
        }
        return codes;
    }

    /** 恢复码摘要（SHA-256，Base64 URL 无填充） */
    public String hashRecoveryCode(String code) {
        String normalized = normalizeCode(code);
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(normalized.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 不可用", e);
        }
    }

    /** 校验动态码；返回命中的时间步（用于一次性消费），未命中返回 null */
    public Long verify(String secretBase32, String code, long nowMs) {
        if (secretBase32 == null || secretBase32.isBlank() || code == null) return null;
        String input = code.trim();
        if (!input.matches("\\d{" + CODE_DIGITS + "}")) return null;
        byte[] key;
        try {
            key = base32Decode(secretBase32);
        } catch (Exception e) {
            return null;
        }
        long step = Math.floorDiv(nowMs / 1000L, STEP_SECONDS);
        for (int d = -WINDOW; d <= WINDOW; d++) {
            long candidate = step + d;
            if (candidate < 0) continue;
            String expected = totp(key, candidate, CODE_DIGITS);
            if (MessageDigest.isEqual(expected.getBytes(StandardCharsets.US_ASCII),
                    input.getBytes(StandardCharsets.US_ASCII))) {
                return candidate;
            }
        }
        return null;
    }

    /** 供同包单元测试用 RFC 6238 标准向量验证 HMAC-SHA1 动态截断正确性 */
    static String codeForStep(String secretBase32, long counter, int digits) {
        return totp(base32Decode(secretBase32), counter, digits);
    }

    /**
     * 校验并一次性消费动态码：命中且该时间步未被用过才通过。
     * usedSteps 由调用方持久化（存每个账号最近用到的时间步，防止 30 秒内重复提交同一码）。
     */
    public boolean consume(String secretBase32, String code, long nowMs, Set<Long> usedSteps) {
        Long step = verify(secretBase32, code, nowMs);
        if (step == null) return false;
        if (usedSteps == null) return false;
        // 同一账号并发提交同一时间步时，contains + add 必须原子，否则可重放同一动态码
        synchronized (usedSteps) {
            if (usedSteps.contains(step)) return false;
            usedSteps.add(step);
            // 只保留最近 3 个步，防止集合无限增长
            if (usedSteps.size() > 3) {
                long min = Long.MAX_VALUE;
                for (long s : usedSteps) min = Math.min(min, s);
                usedSteps.remove(min);
            }
            return true;
        }
    }

    /** 计算指定时间步的 TOTP（RFC 6238 HMAC-SHA1 动态截断） */
    private static String totp(byte[] key, long counter, int digits) {
        byte[] msg = new byte[8];
        for (int i = 7; i >= 0; i--) {
            msg[i] = (byte) (counter & 0xFF);
            counter >>>= 8;
        }
        byte[] hash = hmacSha1(key, msg);
        int offset = hash[hash.length - 1] & 0x0F;
        int binary = ((hash[offset] & 0x7F) << 24)
                | ((hash[offset + 1] & 0xFF) << 16)
                | ((hash[offset + 2] & 0xFF) << 8)
                | (hash[offset + 3] & 0xFF);
        int otp = binary % (int) Math.pow(10, digits);
        return String.format("%0" + digits + "d", otp);
    }

    private static byte[] hmacSha1(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key, "HmacSHA1"));
            return mac.doFinal(data);
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA1 不可用", e);
        }
    }

    /** provisioning URI：供验证器 App 扫码绑定（otpauth:// 标准） */
    public String provisioningUri(String issuer, String account, String secretBase32) {
        String label = percentEncode(issuer + ":" + account);
        return "otpauth://totp/" + label
                + "?secret=" + secretBase32
                + "&issuer=" + percentEncode(issuer)
                + "&algorithm=SHA1&digits=" + CODE_DIGITS + "&period=" + STEP_SECONDS;
    }

    private static String normalizeCode(String code) {
        return code == null ? "" : code.trim().replace("-", "").toUpperCase();
    }

    /** RFC 3986 编码 */
    private static String percentEncode(String s) {
        StringBuilder sb = new StringBuilder();
        for (byte b : s.getBytes(StandardCharsets.UTF_8)) {
            int c = b & 0xFF;
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
                sb.append((char) c);
            } else {
                sb.append('%').append(String.format("%02X", c));
            }
        }
        return sb.toString();
    }

    // ---------------- Base32 (RFC 4648) ----------------

    private static String base32Encode(byte[] data) {
        StringBuilder sb = new StringBuilder();
        int buffer = 0, bits = 0;
        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xFF);
            bits += 8;
            while (bits >= 5) {
                sb.append(BASE32_ALPHABET[(buffer >>> (bits - 5)) & 0x1F]);
                bits -= 5;
            }
        }
        if (bits > 0) {
            sb.append(BASE32_ALPHABET[(buffer << (5 - bits)) & 0x1F]);
        }
        return sb.toString();
    }

    private static byte[] base32Decode(String encoded) {
        String s = encoded.trim().toUpperCase().replace("=", "").replace(" ", "");
        byte[] out = new byte[s.length() * 5 / 8];
        int buffer = 0, bits = 0, idx = 0;
        for (char c : s.toCharArray()) {
            int val = -1;
            for (int i = 0; i < BASE32_ALPHABET.length; i++) {
                if (BASE32_ALPHABET[i] == c) { val = i; break; }
            }
            if (val < 0) throw new IllegalArgumentException("非法 Base32 字符: " + c);
            buffer = (buffer << 5) | val;
            bits += 5;
            if (bits >= 8) {
                out[idx++] = (byte) ((buffer >>> (bits - 8)) & 0xFF);
                bits -= 8;
            }
        }
        if (idx == out.length) return out;
        byte[] trimmed = new byte[idx];
        System.arraycopy(out, 0, trimmed, 0, idx);
        return trimmed;
    }
}
