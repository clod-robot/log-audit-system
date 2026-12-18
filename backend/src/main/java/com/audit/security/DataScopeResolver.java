package com.audit.security;

import com.audit.entity.SysRole;
import com.audit.entity.SysUser;
import com.audit.entity.SysUserRole;
import com.audit.mapper.SysRoleMapper;
import com.audit.mapper.SysUserMapper;
import com.audit.mapper.SysUserRoleMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 数据范围解析器：用户覆盖 &gt; 角色表 &gt; 主角色默认。
 * <p>
 * JwtAuthenticationFilter 每请求调用一次（用户表已在过滤器中查询，此处补充角色关联查询），
 * 结果写入 {@link DataScopeContext} 供查询层过滤；{@code AccessControlService#dataScopeOf}
 * 委托本实现，保证两处口径唯一，避免逻辑漂移。
 *
 * <p>性能与正确性设计：
 * <ul>
 *   <li>过滤器中已查出 {@link SysUser}，通过 {@link #resolve(SysUser)} 复用，避免重复查用户表；</li>
 *   <li>角色定义一次批量查询（{@code selectAllOrderedByCode}）替代原先逐角色 N 次
 *       {@code selectByRoleCode} 的 N+1；</li>
 *   <li>角色定义不做本地缓存：范围调整（收紧/放宽）必须在下一次请求立即生效，
 *       不允许出现"改完权限仍可越权 N 秒"的时间窗。</li>
 * </ul>
 */
@Service
@RequiredArgsConstructor
public class DataScopeResolver {

    public static final Set<String> VALID_SCOPES = Set.of("ALL", "NODE", "SELF");

    private final SysUserMapper userMapper;
    private final SysUserRoleMapper userRoleMapper;
    private final SysRoleMapper roleMapper;

    /** @return ALL/NODE/SELF；用户不存在按最小权限返回 SELF */
    public String resolve(String username) {
        return resolve(userMapper.selectByUsername(username));
    }

    /**
     * 使用已查询出的用户解析数据范围，避免认证链路重复查用户表。
     *
     * @param u 当前用户（可为 null）
     * @return ALL/NODE/SELF；用户不存在按最小权限返回 SELF
     */
    public String resolve(SysUser u) {
        if (u == null) {
            return "SELF";
        }
        if (StringUtils.hasText(u.getDataScopeOverride()) && VALID_SCOPES.contains(u.getDataScopeOverride())) {
            return u.getDataScopeOverride();
        }
        Map<String, String> roleScopes = roleScopes();
        List<SysUserRole> links = userRoleMapper.selectByUserId(u.getId());
        if (links != null) {
            for (SysUserRole link : links) {
                String scope = roleScopes.get(link.getRoleCode());
                if (StringUtils.hasText(scope)) {
                    return scope;
                }
            }
        }
        String primary = roleScopes.get(u.getRole() == null ? "VIEWER" : u.getRole());
        return StringUtils.hasText(primary) ? primary : "SELF";
    }

    /** 角色定义（roleCode -&gt; dataScope）一次批量查询，不缓存，保证权限调整即时生效 */
    private Map<String, String> roleScopes() {
        List<SysRole> roles = roleMapper.selectAllOrderedByCode();
        Map<String, String> scopes = new HashMap<>(Math.max(8, roles == null ? 8 : roles.size() * 2));
        if (roles != null) {
            for (SysRole r : roles) {
                if (r.getRoleCode() != null && StringUtils.hasText(r.getDataScope())) {
                    scopes.put(r.getRoleCode(), r.getDataScope());
                }
            }
        }
        return scopes;
    }
}
