package com.audit.utils;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

/**
 * JWT 工具类
 * 安全修复：密钥不再硬编码，必须从环境变量 AUDIT_JWT_SECRET 注入（>=32 字节），
 * 缺失或过短时直接启动失败，避免伪造令牌。
 */
@Slf4j
@Component
public class JwtUtil {

    /** 无默认值：未配置时启动阶段即校验失败 */
    @Value("${audit.jwt.secret:}")
    private String secret;

    @Value("${audit.jwt.expiration-ms:86400000}")
    private long expirationMs;

    private SecretKey key;

    @PostConstruct
    public void init() {
        if (secret == null || secret.getBytes(StandardCharsets.UTF_8).length < 32) {
            throw new IllegalStateException(
                    "JWT 签名密钥未配置或长度不足 32 字节。请设置环境变量 AUDIT_JWT_SECRET（CSPRNG 生成的 >=32 字节随机值）。");
        }
        if (expirationMs <= 0) {
            throw new IllegalStateException("JWT 有效期 audit.jwt.expiration-ms 必须大于 0");
        }
        this.key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
        log.info("JWT 签名密钥已加载，长度 {} 字节", secret.getBytes(StandardCharsets.UTF_8).length);
    }

    public String generateToken(String username, String role) {
        Map<String, Object> claims = new HashMap<>();
        claims.put("role", role);
        // iat 在 JWT 规范中只有秒级精度；毫秒级签发时间用于"改密/停用后吊销该用户全部旧令牌"的精确判定
        claims.put(CLAIM_IAT_MS, System.currentTimeMillis());
        return Jwts.builder()
                .setClaims(claims)
                .setId(UUID.randomUUID().toString())   // jti：用于服务端注销黑名单
                .setSubject(username)
                .setIssuedAt(new Date())
                .setExpiration(new Date(System.currentTimeMillis() + expirationMs))
                .signWith(key, SignatureAlgorithm.HS256)
                .compact();
    }

    /** claim：令牌用途区分，防止受限令牌被当作正式令牌使用 */
    private static final String CLAIM_PURPOSE = "purpose";
    /** claim：毫秒级签发时间，用于用户级令牌吊销精确比较 */
    private static final String CLAIM_IAT_MS = "iat_ms";
    private static final String PURPOSE_MFA_PENDING = "mfa-pending";
    private static final String PURPOSE_MFA_SETUP = "mfa-setup";
    private static final String PURPOSE_PASSWORD_CHANGE = "pwd-change";
    /** MFA 待验证令牌有效期：3 分钟，仅够完成二次校验 */
    private static final long MFA_PENDING_TTL_MS = 3 * 60 * 1000L;
    /** 强制绑定 MFA / 强制改密的受限令牌有效期：10 分钟 */
    private static final long GATE_TOKEN_TTL_MS = 10 * 60 * 1000L;

    /**
     * 生成「MFA 待验证令牌」：密码+验证码通过但账号开启双因素时下发。
     * 该令牌 purpose=mfa-pending，不能访问任何业务接口，仅用于 /auth/mfa/verify 二次校验。
     */
    public String generateMfaPendingToken(String username, String role) {
        return generateRestrictedToken(username, role, PURPOSE_MFA_PENDING, MFA_PENDING_TTL_MS);
    }

    /**
     * 生成「强制绑定 MFA 令牌」：角色要求 MFA 但账号尚未绑定。
     * 仅可访问 /auth/mfa/setup、/auth/mfa/enable、/auth/mfa/status、/auth/logout。
     */
    public String generateMfaSetupToken(String username, String role) {
        return generateRestrictedToken(username, role, PURPOSE_MFA_SETUP, GATE_TOKEN_TTL_MS);
    }

    /**
     * 生成「强制修改密码令牌」：密码过期或管理员/系统要求首次改密。
     * 仅可访问 /auth/password/change、/auth/logout。
     */
    public String generatePasswordChangeToken(String username, String role) {
        return generateRestrictedToken(username, role, PURPOSE_PASSWORD_CHANGE, GATE_TOKEN_TTL_MS);
    }

    private String generateRestrictedToken(String username, String role, String purpose, long ttlMs) {
        Map<String, Object> claims = new HashMap<>();
        claims.put("role", role);
        claims.put(CLAIM_PURPOSE, purpose);
        claims.put(CLAIM_IAT_MS, System.currentTimeMillis());
        return Jwts.builder()
                .setClaims(claims)
                .setId(UUID.randomUUID().toString())
                .setSubject(username)
                .setIssuedAt(new Date())
                .setExpiration(new Date(System.currentTimeMillis() + ttlMs))
                .signWith(key, SignatureAlgorithm.HS256)
                .compact();
    }

    /** 判断令牌是否为 MFA 待验证令牌（安全过滤器据此拒绝其访问业务接口） */
    public boolean isMfaPending(Claims claims) {
        return claims != null && PURPOSE_MFA_PENDING.equals(claims.get(CLAIM_PURPOSE, String.class));
    }

    /** 令牌用途（正式令牌返回 null；受限令牌返回 purpose 值） */
    public String purposeOf(Claims claims) {
        return claims == null ? null : claims.get(CLAIM_PURPOSE, String.class);
    }

    /** 令牌毫秒级签发时间：优先 iat_ms，旧令牌回退到 iat 秒级时间 */
    public long issuedAtMs(Claims claims) {
        if (claims == null) return 0L;
        Object raw = claims.get(CLAIM_IAT_MS);
        if (raw instanceof Number n) return n.longValue();
        return claims.getIssuedAt() == null ? 0L : claims.getIssuedAt().getTime();
    }

    /** 校验并解析 MFA 待验证令牌，非法/过期/用途不符返回 null */
    public Claims parseMfaPendingOrNull(String token) {
        Claims claims = parseOrNull(token);
        return isMfaPending(claims) ? claims : null;
    }

    public Claims parse(String token) {
        return Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).getBody();
    }

    /** 解析失败返回 null，避免调用方先 validate 再 parse 造成重复解析 */
    public Claims parseOrNull(String token) {
        try {
            return parse(token);
        } catch (JwtException | IllegalArgumentException e) {
            return null;
        }
    }

    public boolean validate(String token) {
        return parseOrNull(token) != null;
    }

    /** 从令牌中安全提取角色，解析失败返回 null */
    public String roleOf(String token) {
        Claims claims = parseOrNull(token);
        return claims == null ? null : claims.get("role", String.class);
    }
}
