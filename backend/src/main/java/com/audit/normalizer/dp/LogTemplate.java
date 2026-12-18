package com.audit.normalizer.dp;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 日志模板：固定 token + 变量槽位。
 *
 * <p>由未知日志学习生成，用于后续同类日志的 DP 对齐与字段抽取。
 * 不可变结构 + 原子计数器，保证并发安全。</p>
 */
public final class LogTemplate {

    private final String id;
    private final String[] tokens;
    /** 缓存不可变 List 视图：DP 匹配每个候选模板都会用，避免 Arrays.asList 反复包装 */
    private final List<String> tokenList;
    private final boolean[] slots;
    private final String shape;
    private final long createdAt;
    private final AtomicLong hits = new AtomicLong();

    public LogTemplate(String id, String[] tokens, boolean[] slots, String shape, long createdAt) {
        this.id = id;
        this.tokens = tokens;
        this.tokenList = List.of(tokens);
        this.slots = slots;
        this.shape = shape;
        this.createdAt = createdAt;
    }

    /** 由 token 序列构建模板：变量类型 token 变为槽位，其余作为固定词 */
    public static LogTemplate build(String[] tokens) {
        boolean[] slots = new boolean[tokens.length];
        StringBuilder shapeBuilder = new StringBuilder(tokens.length * 6);
        for (int i = 0; i < tokens.length; i++) {
            SequenceAligner.TokenType type = SequenceAligner.typeOf(tokens[i]);
            slots[i] = SequenceAligner.isVariableType(type);
            shapeBuilder.append(slots[i] ? "<*>" : tokens[i]).append('\u0001');
        }
        String shape = shapeBuilder.toString();
        return new LogTemplate(sha256(shape).substring(0, 16), tokens, slots, shape, System.currentTimeMillis());
    }

    public String id() {
        return id;
    }

    public String[] tokens() {
        return tokens;
    }

    public List<String> tokenList() {
        return tokenList;
    }

    public boolean[] slots() {
        return slots;
    }

    public String shape() {
        return shape;
    }

    public long createdAt() {
        return createdAt;
    }

    public long hits() {
        return hits.get();
    }

    public void touch() {
        hits.incrementAndGet();
    }

    public int slotCount() {
        int count = 0;
        for (boolean slot : slots) {
            if (slot) {
                count++;
            }
        }
        return count;
    }

    private static String sha256(String text) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(text.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(64);
            for (byte b : digest) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16));
                sb.append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (Exception e) {
            return Integer.toHexString(text.hashCode());
        }
    }
}
