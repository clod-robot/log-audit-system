package com.audit.security;

/**
 * SEC-04：保存检索/定时检索对象级授权辅助。
 *
 * <p>规则与 DataScope 一致：ALL 可见全部；SELF 仅能访问自己创建的对象；
 * NODE 仅能访问归属节点相同的对象，节点缺失时默认拒绝（fail-closed）。
 * 后台定时执行时由执行器重新解析创建者当前范围并写入 {@link DataScopeContext}。</p>
 */
public final class SearchScope {

    private SearchScope() {
    }

    /** 当前请求的数据范围；null 表示 ALL（或系统内部调用） */
    public static DataScopeHelper.Scope current() {
        DataScopeContext.Info info = DataScopeContext.get();
        if (info == null) {
            return null;
        }
        String scope = info.scope() == null ? "SELF" : info.scope();
        if ("ALL".equals(scope)) {
            return null;
        }
        return new DataScopeHelper.Scope(scope, info.username(), info.nodeCode(), false);
    }

    /** 当前范围模式快照（ALL/NODE/SELF），用于对象创建时留痕 */
    public static String currentMode() {
        DataScopeContext.Info info = DataScopeContext.get();
        if (info == null) {
            return "ALL";
        }
        String scope = info.scope() == null ? "SELF" : info.scope();
        return ("ALL".equals(scope) || "NODE".equals(scope)) ? scope : "SELF";
    }

    /** 当前用户节点编码 */
    public static String currentNode() {
        DataScopeContext.Info info = DataScopeContext.get();
        return info == null ? null : info.nodeCode();
    }

    /** 当前用户是否可访问指定归属对象 */
    public static boolean canAccess(DataScopeHelper.Scope scope, String owner, String nodeCode) {
        if (scope == null) {
            return true;
        }
        if ("SELF".equals(scope.mode())) {
            return owner != null && owner.equals(scope.username());
        }
        if ("NODE".equals(scope.mode())) {
            return scope.nodeCode() != null && !scope.nodeCode().isBlank()
                    && scope.nodeCode().equals(nodeCode);
        }
        return false;
    }

    /** 列表查询过滤参数：SELF 按 owner 过滤；NODE 按节点过滤，节点缺失则拒绝全部 */
    public record Filter(String owner, String nodeCode, boolean denyAll) {
    }

    public static Filter filter() {
        DataScopeHelper.Scope scope = current();
        if (scope == null) {
            return new Filter(null, null, false);
        }
        if ("SELF".equals(scope.mode())) {
            return new Filter(scope.username(), null, false);
        }
        if ("NODE".equals(scope.mode())) {
            if (scope.nodeCode() == null || scope.nodeCode().isBlank()) {
                return new Filter(null, null, true);
            }
            return new Filter(null, scope.nodeCode(), false);
        }
        return new Filter(null, null, true);
    }
}
