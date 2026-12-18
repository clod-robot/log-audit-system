package com.audit.security;

import java.util.List;

/**
 * 数据范围 -> 参数化 SQL 片段（供原生 SQL 聚合查询复用）。
 *
 * <p>语义与 resources/mapper/AuditLogMapper.xml 的 {@code LogScope}、
 * AlertEventMapper.xml 的 {@code AlertScope} 片段完全一致：
 * <ul>
 *   <li>SELF —— 仅本人（user_name = 当前账号）</li>
 *   <li>NODE —— node_code = 可见节点</li>
 *   <li>alert_event 无节点归属列，非 SELF 范围在未放行未归属时收敛为空集</li>
 * </ul>
 *
 * <p>片段中的值全部通过参数占位符生成，调用方需按返回顺序把 {@code args}
 * 追加到实际查询参数之后（与 mapper.xml 参数绑定同源，无任何字符串拼接外部输入）。
 */
public final class ScopeSql {

    private ScopeSql() {
    }

    /**
     * 生成以 " AND " 开头的范围条件片段。
     *
     * @param scope        数据范围（null 表示不过滤）
     * @param args         输出参数列表（按占位符顺序追加）
     * @param withNode     表是否含 node_code 归属列（audit_log 为 true，alert_event 为 false）
     * @return SQL 片段；无需过滤时返回空串
     */
    public static String of(DataScopeHelper.Scope scope, List<Object> args, boolean withNode) {
        if (scope == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        switch (scope.mode() == null ? "SELF" : scope.mode()) {
            case "NODE" -> {
                if (!withNode) {
                    appendUnassignedOnly(sb, args, scope.showUnassigned());
                    return sb.toString();
                }
                String node = scope.nodeCode();
                if (node == null || node.isBlank()) {
                    if (scope.showUnassigned()) {
                        sb.append(" AND node_code IS NULL");
                    } else {
                        sb.append(" AND 1 = 0");
                    }
                } else {
                    sb.append(" AND (node_code = ?");
                    args.add(node);
                    if (scope.showUnassigned()) {
                        sb.append(" OR node_code IS NULL");
                    }
                    sb.append(')');
                }
            }
            default -> {
                // SELF：仅本人数据
                sb.append(" AND user_name = ?");
                args.add(scope.username());
            }
        }
        return sb.toString();
    }

    /** 无归属列表：仅当显式放行未归属数据时可见全部，否则为空集 */
    private static void appendUnassignedOnly(StringBuilder sb, List<Object> args, boolean showUnassigned) {
        if (showUnassigned) {
            // 未归属数据对该范围可见（alert_event 全部视为未归属）
        } else {
            sb.append(" AND 1 = 0");
        }
    }
}
