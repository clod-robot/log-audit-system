package com.audit.security;

/**
 * 请求级数据范围上下文（分级分权的行级过滤依据）。
 * <p>
 * 由 JwtAuthenticationFilter 在认证成功时写入（用户名/主角色/数据范围/节点），
 * 业务查询层通过 {@link DataScopeHelper} 读取并注入过滤条件；请求结束时由过滤器统一清理，
 * 避免线程复用导致串号。
 */
public final class DataScopeContext {

    /** 当前登录用户的数据范围快照 */
    public record Info(String username, String role, String scope, String nodeCode) {
    }

    private static final ThreadLocal<Info> CTX = new ThreadLocal<>();

    private DataScopeContext() {
    }

    public static void set(Info info) {
        CTX.set(info);
    }

    /** @return 当前请求数据范围快照；未认证/系统内部调用返回 null（不过滤） */
    public static Info get() {
        return CTX.get();
    }

    public static void clear() {
        CTX.remove();
    }
}
