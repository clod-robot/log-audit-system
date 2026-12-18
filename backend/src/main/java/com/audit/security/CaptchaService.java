package com.audit.security;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.imageio.ImageIO;
import java.awt.*;
import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 图形验证码（登录防自动化）
 * <p>
 * 安全设计：
 * 1. 服务端只存 HMAC-SHA256 摘要（密钥来自 AUDIT_JWT_SECRET），Redis 泄露也无法读出明文；
 * 2. 一次性使用：校验成功或失败都立即删除，杜绝重放；
 * 3. 5 位数字+大小写字母混合，随机字体/大小/旋转，逐列正弦波扭曲 + 噪点 + 干扰线/曲线，
 *    提高机器识别成本，同时控制扭曲幅度以保证人工可读；
 * 4. Redis 存储 5 分钟有效，不可用时降级为单机内存。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CaptchaService {

    private static final String KEY_PREFIX = "audit:captcha:";
    private static final long TTL_SECONDS = 300;
    /** 去掉容易混淆的 0/O/1/I/l */
    private static final char[] CHARS = "23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz".toCharArray();
    private static final int LENGTH = 5;
    private static final int W = 150;
    private static final int H = 48;

    private final StringRedisTemplate redis;
    private final RedisCircuitBreaker breaker;

    @Value("${audit.jwt.secret:}")
    private String secret;

    /** 本地降级存储：id -> 摘要（绝不存明文） */
    private final Map<String, String> local = new ConcurrentHashMap<>();
    private final Map<String, Long> localExpire = new ConcurrentHashMap<>();
    private static final int MAX_LOCAL = 5_000;

    /**
     * 验证码随机源必须是密码学安全随机（SecureRandom，线程安全）：
     * java.util.Random 的 48 位种子可由输出推算，攻击者可预测下一张验证码，绕过登录防自动化。
     */
    private final SecureRandom random = new SecureRandom();

    /** 生成验证码，返回 captchaId + base64 图片 */
    public Map<String, Object> generate() {
        sweepLocal();
        StringBuilder sb = new StringBuilder(LENGTH);
        for (int i = 0; i < LENGTH; i++) sb.append(CHARS[random.nextInt(CHARS.length)]);
        String code = sb.toString();
        String id = UUID.randomUUID().toString().replace("-", "");

        BufferedImage image = render(code, random);
        String imageData;
        try (ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
            ImageIO.write(image, "png", bos);
            imageData = "data:image/png;base64," + Base64.getEncoder().encodeToString(bos.toByteArray());
        } catch (Exception e) {
            throw new IllegalStateException("验证码图片生成失败", e);
        }

        String digest = digest(id, code);
        store(id, digest);
        return Map.of("captchaId", id, "image", imageData);
    }

    /** 一次性校验：无论对错都先删除，杜绝重放。比对 HMAC 摘要，不接触明文 */
    public boolean verify(String id, String code) {
        if (id == null || id.isBlank() || code == null || code.isBlank()) return false;
        code = code.trim();
        if (code.length() != LENGTH) return false;
        String expected = take(id);
        if (expected == null) return false;
        return MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8),
                digest(id, code).getBytes(StandardCharsets.UTF_8));
    }

    private BufferedImage render(String code, SecureRandom rnd) {
        BufferedImage raw = new BufferedImage(W, H, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = raw.createGraphics();
        try {
            g.setColor(new Color(248, 250, 253));
            g.fillRect(0, 0, W, H);

            // 字符：随机字体（衬线/无衬线/等宽）、随机字号、随机倾斜、交错基线
            String[] families = {"SansSerif", "Serif", "Monospaced"};
            for (int i = 0; i < LENGTH; i++) {
                String family = families[rnd.nextInt(families.length)];
                int style = rnd.nextBoolean() ? Font.BOLD : Font.PLAIN;
                int size = 23 + rnd.nextInt(8);
                g.setFont(new Font(family, style, size));
                g.setColor(new Color(15 + rnd.nextInt(60), 25 + rnd.nextInt(55), 60 + rnd.nextInt(90)));
                g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                int x = 12 + i * 27;
                int y = 35 + rnd.nextInt(8) - 4;
                double angle = (rnd.nextDouble() - 0.5) * 0.62;
                g.rotate(angle, x + 10, y - 12);
                g.drawString(String.valueOf(code.charAt(i)), x, y);
                g.rotate(-angle, x + 10, y - 12);
            }

            // 细噪点：提高机器二值化/分割难度，幅度小不影响人眼
            for (int i = 0; i < 90; i++) {
                g.setColor(new Color(205 + rnd.nextInt(40), 205 + rnd.nextInt(40), 210 + rnd.nextInt(40)));
                g.fillRect(rnd.nextInt(W), rnd.nextInt(H), 1, 1);
            }
            for (int i = 0; i < 8; i++) {
                g.setColor(new Color(170 + rnd.nextInt(60), 175 + rnd.nextInt(60), 185 + rnd.nextInt(60)));
                g.drawLine(rnd.nextInt(W), rnd.nextInt(H), rnd.nextInt(W), rnd.nextInt(H));
            }
        } finally {
            g.dispose();
        }

        // 逐列正弦位移：字符产生波浪形变，破坏模板匹配；位移幅度控制在 4px 内保证可读
        BufferedImage out = new BufferedImage(W, H, BufferedImage.TYPE_INT_RGB);
        double p1 = rnd.nextDouble() * Math.PI * 2;
        double p2 = rnd.nextDouble() * Math.PI * 2;
        for (int x = 0; x < W; x++) {
            int shift = (int) Math.round(3.0 * Math.sin(x / 6.0 + p1) + 1.2 * Math.sin(x / 2.7 + p2));
            for (int y = 0; y < H; y++) {
                int sy = Math.min(H - 1, Math.max(0, y - shift));
                out.setRGB(x, y, raw.getRGB(x, sy));
            }
        }
        Graphics2D g2 = out.createGraphics();
        try {
            // 两条穿过字符的浅色曲线
            g2.setColor(new Color(205, 210, 225, 170));
            g2.setStroke(new BasicStroke(1.2f));
            for (int i = 0; i < 2; i++) {
                int y0 = 12 + rnd.nextInt(28);
                g2.drawLine(0, y0, W, Math.max(4, Math.min(H - 4, y0 + rnd.nextInt(16) - 8)));
            }
        } finally {
            g2.dispose();
        }
        return out;
    }

    private String digest(String id, String code) {
        try {
            String key = secret == null || secret.isBlank() ? "audit-captcha-fallback-key" : secret;
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            String normalized = id + ":" + code.trim().toLowerCase(Locale.ROOT);
            return HexFormat.of().formatHex(mac.doFinal(normalized.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("验证码摘要计算失败", e);
        }
    }

    private void store(String id, String digest) {
        if (local.size() < MAX_LOCAL) {
            local.put(id, digest);
            localExpire.put(id, System.currentTimeMillis() + TTL_SECONDS * 1000L);
        }
        if (!breaker.allow()) return;
        try {
            redis.opsForValue().set(KEY_PREFIX + id, digest, Duration.ofSeconds(TTL_SECONDS));
            breaker.onSuccess();
        } catch (RuntimeException e) {
            breaker.onFailure();
            log.warn("Redis 不可用，验证码仅在本机内存生效: {}", e.getMessage());
        }
    }

    private String take(String id) {
        String localDigest = local.remove(id);
        localExpire.remove(id);
        if (!breaker.allow()) return localDigest;
        try {
            String redisDigest = redis.opsForValue().getAndDelete(KEY_PREFIX + id);
            breaker.onSuccess();
            return redisDigest != null ? redisDigest : localDigest;
        } catch (RuntimeException e) {
            breaker.onFailure();
            log.warn("Redis 不可用，验证码降级为本地校验: {}", e.getMessage());
            return localDigest;
        }
    }

    private void sweepLocal() {
        if (localExpire.size() < MAX_LOCAL / 2) return;
        long now = System.currentTimeMillis();
        localExpire.entrySet().removeIf(e -> {
            if (e.getValue() > now) return false;
            local.remove(e.getKey());
            return true;
        });
    }
}
