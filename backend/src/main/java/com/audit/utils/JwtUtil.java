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
        return Jwts.builder()
                .setClaims(claims)
                .setId(UUID.randomUUID().toString())   // jti：用于服务端注销黑名单
                .setSubject(username)
                .setIssuedAt(new Date())
                .setExpiration(new Date(System.currentTimeMillis() + expirationMs))
                .signWith(key, SignatureAlgorithm.HS256)
                .compact();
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
