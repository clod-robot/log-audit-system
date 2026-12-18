package com.audit.security;

import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * 数据范围行级过滤器（分级分权的数据面落地）。
 *
 * <p>语义（与角色 dataScope 一致）：
 * <ul>
 *   <li>ALL / 系统内部调用（无上下文）—— 不过滤（返回 null）</li>
 *   <li>NODE —— 节点维度：仅本节点数据可见</li>
 *   <li>SELF —— 最严格：仅能查看与自己账号名相关的日志/告警</li>
 * </ul>
 *
 * <p>SQL 过滤统一在 mapper.xml 中通过 {@code <sql id="...Scope">} 片段实现，
 * 本类只负责把当前请求的范围解析为可传参的 {@link Scope} 对象，
 * 避免在各处手工拼接 SQL 条件。
 */
@Component
@RequiredArgsConstructor
public class DataScopeHelper {

    /** 未归属（node_code 为空）数据是否对 NODE 范围可见：默认 false（安全优先） */
    @Value("${audit.datascope.show-unassigned:false}")
    private boolean showUnassigned;

    /**
     * 查询范围参数（传入 mapper 方法，由 XML 片段翻译为 SQL 条件）。
     *
     * @param mode           SELF / NODE
     * @param username       当前登录账号（SELF 模式使用）
     * @param nodeCode       可见节点编码（NODE 模式使用）
     * @param showUnassigned 未归属数据是否可见
     */
    public record Scope(String mode, String username, String nodeCode, boolean showUnassigned) {
    }

    /** 解析当前请求的数据范围；返回 null 表示不过滤（ALL 或系统内部调用） */
    public Scope current() {
        DataScopeContext.Info info = DataScopeContext.get();
        if (info == null) {
            return null;
        }
        String scope = info.scope() == null ? "SELF" : info.scope();
        switch (scope) {
            case "ALL":
                return null;
            case "NODE":
                return new Scope("NODE", info.username(), info.nodeCode(), showUnassigned);
            default:
                return new Scope("SELF", info.username(), info.nodeCode(), showUnassigned);
        }
    }

    /** 是否放行未归属数据 */
    public boolean showUnassigned() {
        return showUnassigned;
    }
}
