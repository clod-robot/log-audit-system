package com.audit.analyze.access;

import com.audit.common.BusinessException;
import com.audit.entity.*;
import com.audit.mapper.*;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.*;

/** 分级分权：RBAC 角色权限 + 数据范围 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AccessControlService {

    private static final Set<String> VALID_SCOPES = Set.of("ALL", "NODE", "SELF");
    private static final String ALL = "*";

    /** 可配置权限点目录（菜单 + 关键操作） */
    private static final LinkedHashMap<String, String> PERMISSION_CATALOG = new LinkedHashMap<>();
    static {
        PERMISSION_CATALOG.put("dashboard:view", "态势大屏查看");
        PERMISSION_CATALOG.put("log:view", "日志检索");
        PERMISSION_CATALOG.put("alert:view", "告警查看");
        PERMISSION_CATALOG.put("alert:handle", "告警处置");
        PERMISSION_CATALOG.put("asset:view", "资产查看");
        PERMISSION_CATALOG.put("asset:edit", "资产纳管与编辑");
        PERMISSION_CATALOG.put("rule:view", "规则查看");
        PERMISSION_CATALOG.put("rule:edit", "规则编辑");
        PERMISSION_CATALOG.put("report:view", "报表查看");
        PERMISSION_CATALOG.put("report:export", "报表导出");
        PERMISSION_CATALOG.put("compliance:view", "合规查看");
        PERMISSION_CATALOG.put("compliance:evaluate", "合规评估");
        PERMISSION_CATALOG.put("system:settings", "系统设置");
        PERMISSION_CATALOG.put("access:manage", "用户与权限管理");
        PERMISSION_CATALOG.put("cluster:manage", "分布式节点管理");
        // 三权分立（等保 2.0）：三权互相制衡，任何一权都不拥有完整管理面
        PERMISSION_CATALOG.put("system:manage", "系统管理（资源配置/服务启停/备份）——系统管理员");
        PERMISSION_CATALOG.put("security:manage", "安全管理（检测规则/权限分配/密码策略）——安全管理员");
        PERMISSION_CATALOG.put("audit:manage", "审计监督（操作日志查看分析）——审计管理员");
    }

    private final SysUserMapper userMapper;
    private final SysRoleMapper roleMapper;
    private final SysUserRoleMapper userRoleMapper;
    private final com.audit.security.DataScopeResolver dataScopeResolver;
    private final BCryptPasswordEncoder encoder;
    /** 密码策略（三权分立-安全管理员职责），创建/重置密码时强制校验 */
    private final com.audit.gov.PasswordPolicyService passwordPolicy;
    /** 密码生命周期：强制改密标记、历史密码、会话吊销 */
    private final com.audit.security.PasswordLifecycleService passwordLifecycle;

    /** 首次启动注入内置角色（幂等）。三权分立：SYS/SEC/AUDIT 三权互相制衡，ADMIN 为引导超管 */
    @PostConstruct
    public void initBuiltinRoles() {
        try {
            seed("ADMIN", "系统超级管理员", "引导与应急角色，可管理三权账号", "*", "ALL");
            seed("AUDITOR", "安全审计员", "审计与报表权限，全部数据", "dashboard:view,log:view,alert:view,asset:view,rule:view,report:view,report:export,compliance:view,compliance:evaluate", "ALL");
            seed("OPERATOR", "运维操作员", "告警处置与资产纳管，本节点数据", "dashboard:view,log:view,alert:view,alert:handle,asset:view,asset:edit,report:view", "NODE");
            seed("VIEWER", "只读观察员", "仅查看大屏与日志，本人数据", "dashboard:view,log:view", "SELF");
            // ===== 三权分立（等保 2.0）=====
            seed("SYS_ADMIN", "系统管理员", "日常运维：资源配置/采集接入/存储备份/服务启停；不可修改安全策略与审计日志",
                    "system:manage,dashboard:view,asset:view,cluster:manage,system:settings", "ALL");
            seed("SEC_ADMIN", "安全管理员", "安全策略：检测规则/用户权限分配/密码策略/合规基线；不可操作业务数据与审计日志",
                    "security:manage,access:manage,rule:view,rule:edit,dashboard:view,compliance:view,compliance:evaluate", "ALL");
            seed("AUDIT_ADMIN", "审计管理员", "审计监督：操作日志查看分析、监督系统/安全管理员；不可修改系统配置与任何账号",
                    "audit:manage,dashboard:view,log:view,alert:view,asset:view,rule:view,report:view,report:export,compliance:view", "ALL");
        } catch (Exception e) {
            log.warn("内置角色初始化失败: {}", e.getMessage());
        }
    }

    private void seed(String code, String name, String desc, String perms, String scope) {
        if (roleMapper.selectByRoleCode(code) != null) return;
        SysRole r = new SysRole();
        r.setRoleCode(code);
        r.setRoleName(name);
        r.setDescription(desc);
        r.setPermissions(perms);
        r.setDataScope(scope);
        r.setBuiltin(1);
        r.setEnabled(1);
        r.setDeleted(0L);
        roleMapper.insert(r);
    }

    public List<Map<String, Object>> listUsers() {
        List<Map<String, Object>> out = new ArrayList<>();
        List<SysUser> users = userMapper.selectAllOrderedByUsername();
        // 批量查询用户-角色关联，避免每个用户一次 DB 往返（N+1）
        Map<Long, List<String>> rolesByUser = new HashMap<>();
        if (!users.isEmpty()) {
            List<Long> userIds = users.stream().map(SysUser::getId).filter(Objects::nonNull).toList();
            if (!userIds.isEmpty()) {
                for (SysUserRole link : userRoleMapper.selectByUserIds(userIds)) {
                    rolesByUser.computeIfAbsent(link.getUserId(), k -> new ArrayList<>()).add(link.getRoleCode());
                }
            }
        }
        for (SysUser u : users) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", u.getId());
            m.put("username", u.getUsername());
            m.put("realName", u.getRealName());
            m.put("email", u.getEmail());
            m.put("phone", u.getPhone());
            m.put("role", u.getRole());
            m.put("nodeCode", u.getNodeCode());
            m.put("dataScopeOverride", u.getDataScopeOverride());
            m.put("status", u.getStatus());
            m.put("lastLoginTime", u.getLastLoginTime());
            m.put("roles", rolesByUser.getOrDefault(u.getId(), List.of()));
            out.add(m);
        }
        return out;
    }

    /** 新增/编辑用户：密码仅新建或显式重置时写入，BCrypt 哈希 */
    @Transactional(rollbackFor = Exception.class)
    public String saveUser(Map<String, Object> body) {
        String username = trim(str(body.get("username")));
        if (!StringUtils.hasText(username) || username.length() > 64) return "用户名非法";
        SysUser exist = userMapper.selectByUsername(username);
        SysUser u = exist == null ? new SysUser() : exist;

        // 主角色与附加角色：显式传 roles 才更新关联表，避免未传字段时误清空角色
        String role = trim(str(body.get("role"))).toUpperCase(Locale.ROOT);
        if (!StringUtils.hasText(role)) {
            role = exist != null && StringUtils.hasText(exist.getRole())
                    ? exist.getRole().toUpperCase(Locale.ROOT) : "VIEWER";
        }
        Object rolesRaw = body.get("roles");
        List<String> requestedRoles = rolesRaw == null ? null : parseRoleCodes(String.valueOf(rolesRaw));

        // 防提权 / 三权分立：SEC_ADMIN（非 ADMIN）不得授予 ADMIN、不得修改 ADMIN 账号或自己的角色
        boolean callerAdmin = callerHasRole("ADMIN");
        String caller = callerName();
        if (!callerAdmin) {
            boolean grantsAdmin = "ADMIN".equals(role)
                    || (requestedRoles != null && requestedRoles.contains("ADMIN"));
            if (grantsAdmin) return "仅超级管理员可授予 ADMIN 角色";
            if (exist != null) {
                if (isAdminUser(exist)) return "仅超级管理员可修改 ADMIN 账号";
                if (username.equals(caller)) {
                    String existingRole = StringUtils.hasText(exist.getRole())
                            ? exist.getRole().toUpperCase(Locale.ROOT) : "";
                    if (!role.equals(existingRole)) return "安全管理员不能修改自己的角色";
                    if (requestedRoles != null && !new HashSet<>(requestedRoles).equals(existingRoleCodes(exist))) {
                        return "安全管理员不能修改自己的角色";
                    }
                }
            }
        }
        if ("ADMIN".equals(role) && roleMapper.selectByRoleCode("ADMIN") == null) return "角色不存在: ADMIN";
        if (!"ADMIN".equals(role) && roleMapper.selectByRoleCode(role) == null) return "角色不存在: " + role;
        if (requestedRoles != null) {
            for (String code : requestedRoles) {
                if (roleMapper.selectByRoleCode(code) == null) return "角色不存在: " + code;
            }
        }

        u.setUsername(username);
        u.setRealName(limit(trim(str(body.get("realName"))), 64));
        u.setEmail(limit(trim(str(body.get("email"))), 128));
        u.setPhone(limit(trim(str(body.get("phone"))), 32));
        u.setRole(role);
        u.setNodeCode(limit(trim(str(body.get("nodeCode"))), 64));
        String scope = trim(str(body.get("dataScopeOverride")));
        if (StringUtils.hasText(scope) && !VALID_SCOPES.contains(scope.toUpperCase())) return "数据范围非法";
        u.setDataScopeOverride(StringUtils.hasText(scope) ? scope.toUpperCase() : null);
        String status = str(body.get("status"));
        u.setStatus(status == null || "1".equals(status) ? 1 : 0);
        String pwd = str(body.get("password"));
        if (exist == null) {
            String policyErr = passwordPolicy.validate(pwd);
            if (policyErr != null) return policyErr;
            u.setPassword(encoder.encode(pwd));
            u.setDeleted(0L);
            // 新建账号首次登录必须修改初始密码（等保三级）
            passwordLifecycle.markMustChange(u);
            userMapper.insert(u);
        } else {
            if (StringUtils.hasText(pwd)) {
                String policyErr = passwordPolicy.validate(pwd);
                if (policyErr != null) return policyErr;
                String oldHash = exist.getPassword();
                u.setPassword(encoder.encode(pwd));
                passwordLifecycle.markMustChange(u);
                userMapper.updateById(u);
                passwordLifecycle.recordHistory(u.getId(), oldHash);
                // 管理员重置密码后，该用户此前签发的全部令牌立即失效
                passwordLifecycle.revokeSessions(u.getUsername(), "管理员重置密码");
            } else {
                userMapper.updateById(u);
            }
        }
        if (requestedRoles != null) assignRoles(u.getId(), requestedRoles);
        return null;
    }

    private static List<String> parseRoleCodes(String raw) {
        if (raw == null) return List.of();
        return Arrays.stream(raw.split(","))
                .map(s -> s.trim().toUpperCase(Locale.ROOT))
                .filter(s -> !s.isEmpty())
                .distinct().limit(10).toList();
    }

    /** 当前登录者是否具备指定角色（无认证上下文时按非管理员处理，失败关闭） */
    private static boolean callerHasRole(String role) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()) return false;
        String target = "ROLE_" + role;
        return auth.getAuthorities() != null
                && auth.getAuthorities().stream().anyMatch(a -> target.equals(a.getAuthority()));
    }

    private static String callerName() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return auth == null ? "" : auth.getName();
    }

    /** 目标账号是否拥有 ADMIN 角色（主角色或关联表任一命中） */
    private boolean isAdminUser(SysUser u) {
        if (u == null) return false;
        if ("ADMIN".equalsIgnoreCase(u.getRole())) return true;
        if (u.getId() == null) return false;
        List<SysUserRole> links = userRoleMapper.selectByUserId(u.getId());
        return links != null && links.stream()
                .anyMatch(l -> l.getRoleCode() != null && "ADMIN".equalsIgnoreCase(l.getRoleCode()));
    }

    private Set<String> existingRoleCodes(SysUser u) {
        Set<String> out = new HashSet<>();
        if (u == null) return out;
        if (u.getId() != null) {
            List<SysUserRole> links = userRoleMapper.selectByUserId(u.getId());
            if (links != null) {
                for (SysUserRole l : links) {
                    if (l.getRoleCode() != null) out.add(l.getRoleCode().toUpperCase(Locale.ROOT));
                }
            }
        }
        if (out.isEmpty() && StringUtils.hasText(u.getRole())) {
            out.add(u.getRole().toUpperCase(Locale.ROOT));
        }
        return out;
    }

    /** 分配角色：同步 sys_user_role 与主角色字段（先删后插必须在同一事务内） */
    @Transactional(rollbackFor = Exception.class)
    public void assignRoles(Long userId, List<String> codes) {
        userRoleMapper.deleteByUserId(userId);
        List<String> safe = codes == null ? List.of() : codes.stream()
                .filter(c -> roleMapper.selectByRoleCode(c) != null)
                .distinct().limit(10).toList();
        for (String code : safe) {
            SysUserRole ur = new SysUserRole();
            // 主键与创建时间由 AuditFillInterceptor 自动填充，避免手工毫秒时间戳并发冲突
            ur.setUserId(userId);
            ur.setRoleCode(code);
            userRoleMapper.insert(ur);
        }
        SysUser u = userMapper.selectById(userId);
        if (u != null) {
            // 修复：清空全部角色时必须同步清空主角色字段。原实现仅在非空时更新，
            // 导致"先删关联、权限查询回退到旧 u.role"，被移除的权限实际仍生效（越权残留）。
            u.setRole(safe.isEmpty() ? null : (safe.contains("ADMIN") ? "ADMIN" : safe.get(0)));
            userMapper.updateById(u);
        }
    }

    public boolean toggleUser(Long id, int status) {
        SysUser u = userMapper.selectById(id);
        if (u == null) return false;
        // 非超管（安全管理员）不得停用/启用 ADMIN 账号，避免通过停用超管实现越权
        if (!callerHasRole("ADMIN") && isAdminUser(u)) {
            throw new BusinessException(403, "仅超级管理员可修改 ADMIN 账号状态");
        }
        u.setStatus(status == 1 ? 1 : 0);
        userMapper.updateById(u);
        if (status != 1) {
            // 账号停用后立即吊销该用户全部已签发令牌，避免旧会话在有效期内继续访问
            passwordLifecycle.revokeSessions(u.getUsername(), "管理员停用账号");
        }
        return true;
    }

    public List<SysRole> listRoles() {
        return roleMapper.selectAllOrderedByCode();
    }

    public String saveRole(SysRole role) {
        if (!StringUtils.hasText(role.getRoleCode())) return "角色编码不能为空";
        if (role.getDataScope() != null && !VALID_SCOPES.contains(role.getDataScope())) return "数据范围非法";
        if (role.getPermissions() != null && role.getPermissions().length() > 2000) return "权限列表过长";
        SysRole exist = roleMapper.selectByRoleCode(role.getRoleCode());
        // 内置 ADMIN 角色仅超管可调整，防止安全管理员改写超管角色定义
        if (exist != null && "ADMIN".equalsIgnoreCase(exist.getRoleCode()) && !callerHasRole("ADMIN")) {
            return "仅超级管理员可修改 ADMIN 角色";
        }
        if (exist == null) {
            role.setBuiltin(0);
            role.setEnabled(1);
            role.setDeleted(0L);
            roleMapper.insert(role);
        } else {
            SysRole u = new SysRole();
            u.setId(exist.getId());
            u.setRoleName(role.getRoleName());
            u.setDescription(role.getDescription());
            u.setPermissions(role.getPermissions());
            u.setDataScope(role.getDataScope());
            u.setEnabled(role.getEnabled());
            u.setUpdateTime(java.time.LocalDateTime.now());
            roleMapper.updateById(u);
        }
        return null;
    }

    public boolean deleteRole(Long id) {
        SysRole r = roleMapper.selectById(id);
        if (r == null || (r.getBuiltin() != null && r.getBuiltin() == 1)) return false;
        userRoleMapper.deleteByRoleCode(r.getRoleCode());
        roleMapper.deleteById(id);
        return true;
    }

    /** 用户的权限点集合（角色权限并集，ADMIN 全部） */
    public Set<String> permissionsOf(String username) {
        SysUser u = userByUsername(username);
        Set<String> out = new HashSet<>();
        if (u == null) return out;
        List<String> codes = userRoleMapper.selectByUserId(u.getId()).stream()
                .map(SysUserRole::getRoleCode).toList();
        if (codes.isEmpty() && u.getRole() != null) codes = List.of(u.getRole());
        if (codes.contains("ADMIN")) {
            out.add(ALL);
            out.addAll(PERMISSION_CATALOG.keySet());
            return out;
        }
        for (String code : codes) {
            SysRole r = roleMapper.selectByRoleCode(code);
            if (r == null || r.getPermissions() == null) continue;
            Arrays.stream(r.getPermissions().split(",")).map(String::trim)
                    .filter(PERMISSION_CATALOG::containsKey).forEach(out::add);
        }
        return out;
    }

    /** 数据范围：用户覆盖优先，其次角色，默认 SELF（委托 DataScopeResolver，口径唯一） */
    public String dataScopeOf(String username) {
        return dataScopeResolver.resolve(username);
    }

    public Map<String, String> permissionCatalog() {
        return PERMISSION_CATALOG;
    }

    private SysUser userByUsername(String username) {
        return userMapper.selectByUsername(username);
    }

    private static String str(Object o) { return o == null ? "" : String.valueOf(o); }
    private static String trim(String s) { return s == null ? "" : s.trim(); }
    private static String limit(String s, int max) { return s.length() > max ? s.substring(0, max) : s; }
}
