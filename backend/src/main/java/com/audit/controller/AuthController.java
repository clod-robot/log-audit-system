package com.audit.controller;

import com.audit.analyze.access.AccessControlService;
import com.audit.common.Result;
import com.audit.entity.AlertEvent;
import com.audit.entity.SysUser;
import com.audit.mapper.SysUserMapper;
import com.audit.security.CaptchaService;
import com.audit.security.ClientIpResolver;
import com.audit.security.MfaService;
import com.audit.security.PasswordLifecycleService;
import com.audit.security.SessionIdleService;
import com.audit.security.TokenBlacklistService;
import com.audit.service.AlertService;
import com.audit.service.RuntimeSettings;
import com.audit.utils.IpUtils;
import com.audit.utils.JwtUtil;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.jsonwebtoken.Claims;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.*;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 认证控制器
 * 安全修复：登录失败锁定防暴破、/auth/info 返回真实身份而非硬编码管理员、登出清理上下文
 */
@Slf4j
@Tag(name = "认证", description = "登录与令牌")
@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class AuthController {

    private final SysUserMapper userMapper;
    private final JwtUtil jwtUtil;
    private final BCryptPasswordEncoder encoder;
    private final TokenBlacklistService tokenBlacklistService;
    private final AccessControlService accessControlService;
    private final CaptchaService captchaService;
    private final SessionIdleService sessionIdleService;
    /** 运行时配置：可信代理白名单支持 DB 配置且保存后即时生效 */
    private final RuntimeSettings runtimeSettings;
    /** 客户端真实 IP 解析统一入口：与可信 IP 访问控制使用同一套规则，避免解析行为不一致被绕过 */
    private final ClientIpResolver clientIpResolver;
    /** 告警服务：疑似恶意锁定攻击时产生告警联动 */
    private final AlertService alertService;
    /** Redis：登录失败计数的跨实例共享存储（蓝绿切换后锁定态不丢失） */
    private final StringRedisTemplate redis;
    /** JSON 序列化：FailCounter <-> Redis 值 */
    private final ObjectMapper objectMapper;
    /** MFA 双因素认证（等保三级身份鉴别） */
    private final MfaService mfaService;
    /** 密码生命周期（过期/首登强制改密/历史密码/会话吊销） */
    private final PasswordLifecycleService passwordLifecycleService;

    /**
     * 登录失败计数：key = "ip|用户名" / "用户:用户名" / "ip:x.x.x.x"。
     *
     * <p>内存为快路径，Redis 为跨实例权威存储。写操作同步落 Redis；读操作内存未命中时
     * 按需从 Redis 加载到内存（新实例启动后第一次判定即可继承旧实例的锁定态）。
     * Redis 不可用时降级为纯内存——绝不能因为 Redis 故障就放行爆破。</p>
     */
    private static final ConcurrentHashMap<String, FailCounter> FAILS = new ConcurrentHashMap<>();
    /** Redis 键前缀，TTL 略大于锁定时长保证过期自动清理 */
    private static final String FAIL_KEY_PREFIX = "audit:loginfail:";
    /** 锁定 1 小时 + 5 分钟缓冲，键过期即自动清理，无需手动扫描 */
    private static final Duration FAIL_KEY_TTL = Duration.ofMinutes(65);
    private static final Object FAIL_PERSIST_LOCK = new Object();
    /** 连续失败 5 次即触发锁定（客户端维度与账号维度一致），锁定 1 小时 */
    private static final int MAX_FAIL_PER_CLIENT = 5;
    private static final int MAX_FAIL_PER_USER = 5;
    /**
     * 单 IP 跨账号失败阈值（防「密码喷洒」）：攻击者变换用户名时，
     * "ip|用户名" 维度每次都是新桶，必须额外有与用户名无关的 IP 维度配额。
     * 30 次/小时兼顾办公 NAT 共用出口的误伤概率。
     */
    private static final int MAX_FAIL_PER_IP = 30;
    private static final long LOCK_MS = 60 * 60 * 1000L;
    private static final int MAX_TRACKED_KEYS = 20_000;
    private static final int MAX_USERNAME_LEN = 64;
    private static final int MAX_PASSWORD_LEN = 128;

    /** 不存在的用户也执行一次 BCrypt 校验，避免通过响应耗时枚举用户名 */
    private static final String DUMMY_HASH =
            "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy";

    /** 验证码获取频率限制：同一 IP 每分钟最多 60 次，压低批量刷图 + OCR 的吞吐 */
    private static final ConcurrentHashMap<String, RateWindow> CAPTCHA_REQ = new ConcurrentHashMap<>();
    private static final int CAPTCHA_RATE_PER_MIN = 60;
    private static final long RATE_WINDOW_MS = 60_000L;

    @Operation(summary = "图形验证码（一次性，5 分钟有效）")
    @GetMapping("/captcha")
    public Result<Map<String, Object>> captcha(HttpServletRequest request) {
        String ip = clientIp(request);
        long now = System.currentTimeMillis();
        if (CAPTCHA_REQ.size() > MAX_TRACKED_KEYS) {
            // 只清理过期窗口，避免 clear() 把正常用户的配额一起重置（也防止被刷表后清零绕过）
            CAPTCHA_REQ.entrySet().removeIf(e -> e.getValue().expired(now));
        }
        RateWindow window = CAPTCHA_REQ.computeIfAbsent(ip, k -> new RateWindow(now));
        if (!window.tryAcquire(now, CAPTCHA_RATE_PER_MIN)) {
            return Result.fail(429, "验证码请求过于频繁，请稍后再试");
        }
        return Result.ok(captchaService.generate());
    }

    @Operation(summary = "登录")
    @PostMapping("/login")
    public Result<Map<String, Object>> login(@RequestBody Map<String, String> body, HttpServletRequest request) {
        String clientIp = clientIp(request);
        String ipKey = "ip:" + clientIp;
        // 单 IP 跨账号失败配额（防密码喷洒）：先于验证码校验，锁定期间不再消耗验证码渲染资源
        if (isLocked(ipKey)) {
            return Result.fail(429, "该来源失败次数过多，已临时限制登录，请稍后再试");
        }
        String username = body.get("username");
        String password = body.get("password");
        // 图形验证码先于账号密码校验，避免泄露账号存在性；一次性使用，错误即作废
        if (!captchaService.verify(body.get("captchaId"), body.get("captchaCode"))) {
            return Result.fail(400, "验证码错误或已过期，请点击图片刷新");
        }
        if (username == null || password == null || username.isBlank() || password.isEmpty()) {
            return Result.fail(400, "用户名或密码不能为空");
        }
        username = username.trim();
        if (username.length() > MAX_USERNAME_LEN || password.length() > MAX_PASSWORD_LEN) {
            return Result.fail(400, "用户名或密码长度非法");
        }

        String clientKey = clientIp + "|" + username;
        String userKey = "user:" + username;

        if (isLocked(clientKey) || isLocked(userKey)) {
            return Result.fail(429, "失败次数过多，账号已临时锁定，请稍后再试");
        }

        SysUser user = userMapper.selectByUsername(username);
        // 无论用户是否存在都执行 BCrypt，保证耗时一致；脏哈希/空哈希按校验失败处理，不抛 500
        boolean matched;
        try {
            matched = encoder.matches(password, user != null ? user.getPassword() : DUMMY_HASH);
        } catch (RuntimeException e) {
            matched = false;
            log.warn("密码哈希校验异常（按失败处理）: user={}, {}", username, e.getMessage());
        }
        if (user == null || !matched) {
            // 三个维度同时计数：IP 全局（防喷洒）、IP+账号（防定点爆破）、账号（防分布式爆破）
            recordFailure(ipKey, MAX_FAIL_PER_IP, clientIp, null);
            recordFailure(clientKey, MAX_FAIL_PER_CLIENT, clientIp, null);
            // 账号维度防"恶意锁定攻击"：失败来源 IP 达到阈值时不锁账号、并解锁已有账号锁，
            // 攻击者无法靠换 IP 输错密码把别人的账号锁死；分布式爆破由各来源 IP 自己被锁来遏制。
            recordFailure(userKey, MAX_FAIL_PER_USER, clientIp, username);
            log.warn("登录失败: {} from {}（剩余尝试 {} 次）", username, clientIp,
                    Math.min(remainingAttempts(clientKey, MAX_FAIL_PER_CLIENT),
                            remainingAttempts(userKey, MAX_FAIL_PER_USER)));
            return Result.fail(401, "用户名或密码错误");
        }
        if (user.getStatus() != null && user.getStatus() == 0) {
            return Result.fail(403, "账号已被禁用");
        }

        // 密码校验通过，清除客户端/账号维度计数（内存 + Redis 同步）。
        // 注意：不能清除 ipKey —— 否则攻击者用自己掌握的合法账号登录一次即可重置 IP 全局配额。
        removeFail(clientKey);
        removeFail(userKey);
        String role = user.getRole() == null || user.getRole().isBlank() ? "VIEWER" : user.getRole();

        // 等保三级双因素：账号启用了 MFA 时，第一因子（密码）通过后不下发正式令牌，
        // 只发短时效 pending 令牌，要求第二因子（动态码）校验通过后才签发正式令牌。
        if (user.getMfaEnabled() != null && user.getMfaEnabled() == 1) {
            String pending = jwtUtil.generateMfaPendingToken(user.getUsername(), role);
            Map<String, Object> mfaData = new HashMap<>();
            mfaData.put("mfaRequired", true);
            mfaData.put("mfaToken", pending);
            log.info("用户密码校验通过，等待 MFA 二次校验: {} from {}", username, clientIp);
            return Result.ok(mfaData);
        }

        log.info("用户密码校验通过: {} from {}", username, clientIp);
        return Result.ok(gateAfterFirstFactor(user));
    }

    /**
     * 第一因子（密码，及必要时的 MFA）通过后的统一闸门：
     * <ol>
     *   <li>角色要求强制 MFA 但尚未绑定 → 仅下发 mfa-setup 受限令牌，引导绑定；</li>
     *   <li>密码已过期或首次登录/被重置 → 仅下发 pwd-change 受限令牌，引导改密；</li>
     *   <li>否则签发正式登录令牌。</li>
     * </ol>
     */
    private Map<String, Object> gateAfterFirstFactor(SysUser user) {
        String username = user.getUsername();
        String role = user.getRole() == null || user.getRole().isBlank() ? "VIEWER" : user.getRole();
        boolean mfaBound = user.getMfaEnabled() != null && user.getMfaEnabled() == 1;
        if (!mfaBound && isMfaEnforced(role)) {
            Map<String, Object> data = new HashMap<>();
            data.put("mfaSetupRequired", true);
            data.put("mfaSetupToken", jwtUtil.generateMfaSetupToken(username, role));
            log.info("账号角色 {} 要求强制 MFA 但未绑定，引导绑定: {}", role, username);
            return data;
        }
        if (passwordLifecycleService.mustChangePassword(user)) {
            Map<String, Object> data = new HashMap<>();
            data.put("passwordChangeRequired", true);
            data.put("changeToken", jwtUtil.generatePasswordChangeToken(username, role));
            log.info("账号 {} 需要强制修改密码（过期/首次登录/被重置）", username);
            return data;
        }
        log.info("用户登录成功: {} role={}", username, role);
        return buildLoginData(username, user.getRealName(), role);
    }

    /**
     * 角色是否要求强制绑定 MFA。
     * 运行时配置项 audit.security.mfa-enforce-roles（逗号分隔角色，默认高权限四角色）；
     * 设为 NONE 或空可关闭（不建议）。
     */
    private boolean isMfaEnforced(String role) {
        String cfg = runtimeSettings.get("audit.security.mfa-enforce-roles",
                "ADMIN,SYS_ADMIN,SEC_ADMIN,AUDIT_ADMIN");
        if (cfg == null || cfg.isBlank()) {
            return false;
        }
        String r = role == null ? "" : role.trim();
        for (String item : cfg.split(",")) {
            String s = item.trim();
            if (!s.isEmpty() && s.equalsIgnoreCase(r)) {
                return true;
            }
        }
        return false;
    }

    /** 当前请求 Authorization 中令牌的 purpose（正式令牌/缺失/非法均返回 null） */
    private String currentTokenPurpose(HttpServletRequest request) {
        String auth = request.getHeader("Authorization");
        if (auth == null || !auth.startsWith("Bearer ")) {
            return null;
        }
        Claims claims = jwtUtil.parseOrNull(auth.substring(7).trim());
        return jwtUtil.purposeOf(claims);
    }

    /** 签发正式登录令牌并开始空闲计时（普通登录与 MFA 二次校验通过共用） */
    private Map<String, Object> buildLoginData(String username, String realName, String role) {
        String token = jwtUtil.generateToken(username, role);
        Claims claims = jwtUtil.parseOrNull(token);
        sessionIdleService.touch(tokenBlacklistService.keyOf(token, claims));
        Map<String, Object> data = new HashMap<>();
        data.put("token", token);
        data.put("username", username);
        data.put("realName", realName);
        data.put("role", role);
        data.put("idleTimeoutMs", sessionIdleService.getIdleTimeoutMs());
        return data;
    }

    /**
     * MFA 二次校验（第二因子）。凭第一步下发的 pending 令牌 + 动态码/恢复码完成登录。
     * pending 令牌 3 分钟有效，且只能访问本接口（安全过滤器已拦截其访问业务接口）。
     */
    @Operation(summary = "MFA 二次校验")
    @PostMapping("/mfa/verify")
    public Result<Map<String, Object>> mfaVerify(@RequestBody Map<String, String> body) {
        String pending = body.get("mfaToken");
        String code = body.get("code");
        if (pending == null || pending.isBlank() || code == null || code.isBlank()) {
            return Result.fail(400, "令牌或动态码不能为空");
        }
        Claims claims = jwtUtil.parseMfaPendingOrNull(pending);
        if (claims == null || claims.getSubject() == null) {
            return Result.fail(401, "二次验证已过期，请重新登录");
        }
        String username = claims.getSubject();
        SysUser user = userMapper.selectByUsername(username);
        if (user == null || (user.getStatus() != null && user.getStatus() == 0)) {
            return Result.fail(403, "账号不可用");
        }
        try {
            mfaService.verifyForLogin(username, code.trim());
        } catch (com.audit.common.BusinessException e) {
            return Result.fail(e.getCode(), e.getMessage());
        }
        log.info("用户 MFA 二次校验通过: {}", username);
        return Result.ok(gateAfterFirstFactor(user));
    }

    /**
     * 修改密码（两种入口）：
     * <ul>
     *   <li>自助改密：携带正式令牌 + 原密码；</li>
     *   <li>强制改密：登录后携带 pwd-change 受限令牌（原密码已由登录流程校验，无需重复提交）。</li>
     * </ul>
     * 成功后该用户全部旧令牌立即失效，并返回新令牌让当前会话继续。
     */
    @Operation(summary = "修改密码")
    @PostMapping("/password/change")
    public Result<Map<String, Object>> changePassword(@RequestBody Map<String, String> body,
                                                      HttpServletRequest request) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()) return Result.fail(401, "未认证");
        String username = auth.getName();
        boolean forceFlow = "pwd-change".equals(currentTokenPurpose(request));
        String err = passwordLifecycleService.changePassword(
                username, body.get("oldPassword"), body.get("newPassword"), !forceFlow);
        if (err != null) return Result.fail(400, err);
        SysUser user = userMapper.selectByUsername(username);
        if (user == null) return Result.fail(401, "用户不存在");
        String role = user.getRole() == null || user.getRole().isBlank() ? "VIEWER" : user.getRole();
        log.info("密码修改完成（{}），签发新令牌: {}", forceFlow ? "强制改密" : "自助改密", username);
        // 旧令牌已被用户级吊销；签发新令牌保证当前会话平滑衔接
        return Result.ok(buildLoginData(username, user.getRealName(), role));
    }

    /** 当前用户 MFA 状态（需认证） */
    @Operation(summary = "查询 MFA 状态")
    @GetMapping("/mfa/status")
    public Result<Map<String, Object>> mfaStatus() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()) return Result.fail(401, "未认证");
        return Result.ok(mfaService.status(auth.getName()));
    }

    /** 初始化 MFA 绑定：生成密钥与恢复码（需认证，返回明文仅一次） */
    @Operation(summary = "初始化 MFA 绑定")
    @PostMapping("/mfa/setup")
    public Result<Map<String, Object>> mfaSetup() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()) return Result.fail(401, "未认证");
        try {
            return Result.ok(mfaService.setup(auth.getName(), "LogAudit") );
        } catch (com.audit.common.BusinessException e) {
            return Result.fail(e.getCode(), e.getMessage());
        }
    }

    /** 确认启用 MFA（需认证，提交验证器动态码） */
    @Operation(summary = "启用 MFA")
    @PostMapping("/mfa/enable")
    public Result<Map<String, Object>> mfaEnable(@RequestBody Map<String, String> body, HttpServletRequest request) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()) return Result.fail(401, "未认证");
        String code = body.get("code");
        if (code == null || code.isBlank()) return Result.fail(400, "动态码不能为空");
        try {
            mfaService.enable(auth.getName(), code.trim());
        } catch (com.audit.common.BusinessException e) {
            return Result.fail(e.getCode(), e.getMessage());
        }
        // MFA 状态变更后立即吊销此前签发的全部令牌：
        // 防止开启 MFA 前窃取的旧会话继续免二次因子访问，也防止解绑后旧会话沿用。
        passwordLifecycleService.revokeSessions(auth.getName(), "启用 MFA");
        // 登录流程中的强制绑定（mfa-setup 受限令牌）：绑定完成后继续登录，
        // 以下新签发的令牌 iat_ms 晚于吊销时刻，不受本次吊销影响，签发正式令牌或进入下一步（强制改密）
        if ("mfa-setup".equals(currentTokenPurpose(request))) {
            SysUser user = userMapper.selectByUsername(auth.getName());
            if (user != null) {
                log.info("强制 MFA 绑定完成，继续登录流程: {}", auth.getName());
                return Result.ok(gateAfterFirstFactor(user));
            }
        }
        return Result.ok(null);
    }

    /** 解绑 MFA（需认证，提交动态码或恢复码二次确认） */
    @Operation(summary = "解绑 MFA")
    @PostMapping("/mfa/disable")
    public Result<Void> mfaDisable(@RequestBody Map<String, String> body) {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()) return Result.fail(401, "未认证");
        String code = body.get("code");
        if (code == null || code.isBlank()) return Result.fail(400, "动态码或恢复码不能为空");
        try {
            mfaService.disable(auth.getName(), code.trim());
            // 解绑后强制所有旧会话重新登录（重新经过用户名口令校验）
            passwordLifecycleService.revokeSessions(auth.getName(), "解绑 MFA");
            return Result.ok();
        } catch (com.audit.common.BusinessException e) {
            return Result.fail(e.getCode(), e.getMessage());
        }
    }

    /**
     * 登录锁定状态查询（免认证）：
     * 登录页刷新/重新打开时据此恢复全屏阻断界面，避免刷新绕过锁定提示。
     * 仅返回锁定布尔值与剩余秒数，不泄露失败计数细节。
     */
    @Operation(summary = "登录锁定状态查询")
    @GetMapping("/lock-status")
    public Result<Map<String, Object>> lockStatus(@RequestParam(required = false) String username,
                                                  HttpServletRequest request) {
        boolean locked = false;
        long remainMs = 0;
        String ip = clientIp(request);
        // IP 全局配额与用户名无关，先单独判断
        String ipKey = "ip:" + ip;
        if (isLocked(ipKey)) {
            locked = true;
            remainMs = lockRemainMs(ipKey);
        }
        if (username != null && !username.isBlank()) {
            String u = username.trim();
            // 三个维度任一锁定都要让登录页进入阻断态（含 IP 全局配额）
            for (String key : new String[]{ip + "|" + u, "user:" + u}) {
                if (isLocked(key)) {
                    locked = true;
                    remainMs = Math.max(remainMs, lockRemainMs(key));
                }
            }
        }
        Map<String, Object> data = new HashMap<>();
        data.put("locked", locked);
        data.put("remainingSeconds", locked ? (int) Math.ceil(remainMs / 1000.0) : 0);
        data.put("maxFail", MAX_FAIL_PER_CLIENT);
        data.put("lockMinutes", LOCK_MS / 60000);
        return Result.ok(data);
    }

    @Operation(summary = "当前用户信息")
    @GetMapping("/info")
    public Result<Map<String, Object>> info() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        Map<String, Object> data = new HashMap<>();
        if (auth == null || !auth.isAuthenticated()) {
            return Result.fail(401, "未认证");
        }
        String role = auth.getAuthorities().stream()
                .map(a -> a.getAuthority())
                .filter(a -> a.startsWith("ROLE_"))
                .map(a -> a.substring(5))
                .findFirst().orElse("VIEWER");
        data.put("username", auth.getName());
        data.put("role", role);
        // 返回真实权限点用于前端菜单裁剪；后端仍逐接口校验，前端不做授权决策
        data.put("permissions", accessControlService.permissionsOf(auth.getName()));
        data.put("dataScope", accessControlService.dataScopeOf(auth.getName()));
        data.put("idleTimeoutMs", sessionIdleService.getIdleTimeoutMs());
        return Result.ok(data);
    }

    @Operation(summary = "退出登录")
    @PostMapping("/logout")
    public Result<Void> logout(HttpServletRequest request) {
        String auth = request.getHeader("Authorization");
        if (auth != null && auth.startsWith("Bearer ")) {
            String token = auth.substring(7).trim();
            Claims claims = jwtUtil.parseOrNull(token);
            if (claims != null) {
                // 写入服务端黑名单：令牌在剩余有效期内不可再使用
                tokenBlacklistService.revoke(token, claims);
            }
        }
        SecurityContextHolder.clearContext();
        return Result.ok();
    }

    // ---------------------------------------------------------------- 内部方法

    /**
     * 取计数：内存优先；内存未命中时从 Redis 加载（新实例继承旧实例锁定态）。
     * 用 computeIfAbsent 保证并发下同一 key 只初始化一次。
     */
    private FailCounter getOrLoad(String key) {
        return FAILS.computeIfAbsent(key, this::loadFromRedis);
    }

    /** 从 Redis 加载单个计数快照；Redis 不可用或未命中时返回全新计数（降级纯内存） */
    private FailCounter loadFromRedis(String key) {
        try {
            String json = redis.opsForValue().get(FAIL_KEY_PREFIX + key);
            if (json != null && !json.isEmpty()) {
                FailCounterSnapshot snap = objectMapper.readValue(json, FailCounterSnapshot.class);
                FailCounter c = FailCounter.fromSnapshot(snap);
                if (!c.stale()) {
                    return c;
                }
            }
        } catch (Exception e) {
            log.debug("从 Redis 加载失败计数失败，按新计数处理: {}", e.getMessage());
        }
        return new FailCounter();
    }

    /** 持久化单个计数到 Redis（同时已在内存 FAILS 中） */
    private void persist(String key, FailCounter counter) {
        try {
            String json = objectMapper.writeValueAsString(counter.toSnapshot());
            redis.opsForValue().set(FAIL_KEY_PREFIX + key, json, FAIL_KEY_TTL);
        } catch (Exception e) {
            log.debug("持久化失败计数到 Redis 失败，降级纯内存: {}", e.getMessage());
        }
    }

    /** 删除内存与 Redis 中的计数（管理员解锁 / 登录成功后清除） */
    private void removeFail(String key) {
        FAILS.remove(key);
        try {
            redis.delete(FAIL_KEY_PREFIX + key);
        } catch (Exception e) {
            log.debug("删除 Redis 失败计数失败: {}", e.getMessage());
        }
    }

    private boolean isLocked(String key) {
        FailCounter counter = getOrLoad(key);
        return counter != null && counter.locked();
    }

    /** 剩余锁定毫秒数（未锁定返回 0） */
    private long lockRemainMs(String key) {
        FailCounter counter = getOrLoad(key);
        if (counter == null || !counter.locked()) return 0;
        return Math.max(0, counter.lockUntil - System.currentTimeMillis());
    }

    /** 距下次锁定的剩余可尝试次数 */
    private int remainingAttempts(String key, int maxFail) {
        FailCounter counter = getOrLoad(key);
        if (counter == null) return maxFail;
        if (counter.locked()) return 0;
        return Math.max(0, maxFail - counter.count.get());
    }

    /**
     * 记录一次失败并判断是否锁定。
     *
     * @param key      计数键（"ip|用户名" 或 "user:用户名"）
     * @param maxFail  锁定阈值
     * @param sourceIp 本次失败来源 IP
     * @param username 账号维度的用户名（客户端维度传 null；用于恶意锁定攻击判定与告警）
     */
    private void recordFailure(String key, int maxFail, String sourceIp, String username) {
        cleanupIfNeeded();
        FailCounter counter = getOrLoad(key);
        counter.increment(sourceIp);
        if (username != null && counter.distinctSources() >= DISTRIBUTED_SOURCE_THRESHOLD) {
            // 同一账号的失败来自多个不同来源：判定为"恶意锁定攻击/分布式爆破"。
            // 不锁账号本身（防 DoS：攻击者故意输错锁死真实账号），并解除已存在的账号锁；
            // 各来源 IP 仍按客户端维度各自达到 5 次后被锁，爆破面已被遏制。
            boolean wasLocked = counter.lockUntil > 0;
            counter.lockUntil = 0;
            counter.count.set(0);
            log.warn("账号 {} 失败来源 IP 达到 {} 个，判定为疑似恶意锁定攻击，不执行账号锁定{}",
                    username, counter.distinctSources(), wasLocked ? "，并解除已有锁定" : "");
            if (counter.sources.size() == DISTRIBUTED_SOURCE_THRESHOLD) {
                raiseLockoutAbuseAlert(username);
            }
            persist(key, counter);
            return;
        }
        if (counter.count.get() >= maxFail) {
            counter.lockUntil = System.currentTimeMillis() + LOCK_MS;
            log.warn("登录失败次数超限，临时锁定 {} 分钟: {}", LOCK_MS / 60000, key);
        }
        persist(key, counter);
    }

    /** 账号维度恶意锁定攻击判定阈值：失败来源 IP 数量 */
    private static final int DISTRIBUTED_SOURCE_THRESHOLD = 3;

    /** 恶意锁定攻击告警去重：每个账号在锁定窗口内只产生一条 */
    private static final ConcurrentHashMap<String, Long> LOCK_ABUSE_ALERTED = new ConcurrentHashMap<>();

    /** 产生"疑似恶意锁定攻击"安全告警（1 小时内同一账号去重） */
    private void raiseLockoutAbuseAlert(String username) {
        long now = System.currentTimeMillis();
        Long last = LOCK_ABUSE_ALERTED.put(username, now);
        if (last != null && now - last < LOCK_MS) {
            return;
        }
        if (LOCK_ABUSE_ALERTED.size() > MAX_TRACKED_KEYS) LOCK_ABUSE_ALERTED.clear();
        try {
            AlertEvent alert = new AlertEvent();
            alert.setEventId("LOCK-ABUSE-" + Long.toHexString(now) + "-" + username.hashCode());
            alert.setAlertTitle("账号登录失败锁定疑似遭恶意利用（多IP分布式失败）");
            alert.setAlertType("账号异常");
            alert.setThreatLevel(3);
            alert.setRuleName("登录锁定防滥用");
            alert.setUserName(username);
            alert.setRiskScore(60);
            alert.setRawMessage("账号 " + username + " 的登录失败来自 " + DISTRIBUTED_SOURCE_THRESHOLD
                    + " 个及以上不同来源 IP，疑似攻击者故意输错密码以锁死该账号（恶意锁定攻击）。"
                    + "系统已拒绝锁定该账号，仅对参与失败的各来源 IP 维持客户端维度锁定。请确认失败来源是否异常。");
            alert.setStatus(0);
            alert.setEventTime(LocalDateTime.now());
            alertService.createAlert(alert);
        } catch (Exception e) {
            log.warn("恶意锁定攻击告警写入失败: {}", e.getMessage());
        }
    }

    /** 管理员解锁：清除指定账号的全部失败计数（账号维度 + 含该账号的客户端维度） */
    @Operation(summary = "管理员解锁登录锁定")
    @org.springframework.web.bind.annotation.DeleteMapping("/lock/{username}")
    @org.springframework.security.access.prepost.PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    public Result<Void> unlock(@org.springframework.web.bind.annotation.PathVariable String username) {
        String u = username == null ? "" : username.trim();
        // 先收集命中键再逐个删除（内存 + Redis 同步），避免在遍历中修改集合
        List<String> hit = FAILS.keySet().stream()
                .filter(k -> k.equals("user:" + u) || k.endsWith("|" + u))
                .toList();
        hit.forEach(this::removeFail);
        // 支持按 IP 解锁（单 IP 跨账号配额被触发时，管理员可显式放行该来源）
        if (com.audit.utils.IpUtils.isIpLiteral(u)) {
            removeFail("ip:" + com.audit.utils.IpUtils.normalize(u));
        }
        log.info("管理员解锁登录锁定: {}", u);
        return Result.ok(null);
    }

    /** 防止失败计数表被大量随机用户名撑爆内存 */
    private void cleanupIfNeeded() {
        if (FAILS.size() <= MAX_TRACKED_KEYS) {
            return;
        }
        long now = System.currentTimeMillis();
        // 第一轮：剔除已过锁定窗口的过期条目
        FAILS.entrySet().removeIf(e -> now - e.getValue().lastFailAt > LOCK_MS);
        if (FAILS.size() > MAX_TRACKED_KEYS) {
            // 安全修复：不再整体 clear()（会一次性抹掉所有锁定状态，被攻击者用
            // 大量随机用户名主动触发清空后即可对真实账号重新爆破）。
            // 改为按"最近失败时间"淘汰最旧的一批，仍在锁定窗口内的账号保持锁定。
            // 只淘汰「未锁定」的最旧条目：原实现会把仍在锁定期内的受害者条目一起淘汰，
            // 攻击者可用大量随机用户名触发淘汰来提前解除目标账号的锁定。
            List<String> oldest = FAILS.entrySet().stream()
                    .filter(e -> !e.getValue().locked())
                    .sorted(java.util.Comparator.comparingLong(e -> e.getValue().lastFailAt))
                    .limit(FAILS.size() / 2)
                    .map(java.util.Map.Entry::getKey)
                    .toList();
            oldest.forEach(FAILS::remove);
            log.warn("登录失败计数表超过上限({})，按最近失败时间淘汰最旧 {} 条（保留锁定中的条目）",
                    MAX_TRACKED_KEYS, oldest.size());
        }
    }

    /**
     * 客户端真实 IP：统一走 {@link ClientIpResolver}。
     * 仅当直连对端是已配置的可信代理时才采信 X-Forwarded-For，
     * 否则攻击者可伪造该头绕过登录失败锁定。
     */
    private String clientIp(HttpServletRequest request) {
        return clientIpResolver.resolve(request);
    }

    /**
     * 固定窗口限流桶（每 IP 一个）。
     * 原实现用 long[] 在 computeIfAbsent 后自增，数组元素自增不是原子操作，
     * 并发请求会丢计数导致限流被绕过；这里用 synchronized 保证窗口切换与计数原子。
     */
    private static final class RateWindow {
        private long windowStart;
        private int count;

        RateWindow(long now) {
            this.windowStart = now;
        }

        synchronized boolean tryAcquire(long now, int limit) {
            if (now - windowStart > RATE_WINDOW_MS) {
                windowStart = now;
                count = 0;
            }
            return ++count <= limit;
        }

        synchronized boolean expired(long now) {
            return now - windowStart > RATE_WINDOW_MS;
        }
    }

    private static final class FailCounter {
        private final AtomicInteger count = new AtomicInteger();
        private volatile long lastFailAt;
        private volatile long lockUntil;
        /** 失败来源 IP 集合（上限 8 个，足够判定分布式/恶意锁定攻击） */
        private final Set<String> sources = ConcurrentHashMap.newKeySet();

        void increment(String sourceIp) {
            count.incrementAndGet();
            lastFailAt = System.currentTimeMillis();
            if (sourceIp != null && sources.size() < 8) {
                sources.add(sourceIp);
            }
        }

        /** 去重后的失败来源 IP 数量 */
        int distinctSources() {
            return sources.size();
        }

        boolean locked() {
            long until = lockUntil;
            if (until > 0 && until <= System.currentTimeMillis()) {
                // 锁定期结束，重置计数
                lockUntil = 0;
                count.set(0);
                return false;
            }
            return until > System.currentTimeMillis();
        }

        /** 快照是否过期：超过锁定窗口无活动，视为可丢弃（Redis 加载时忽略） */
        boolean stale() {
            return lastFailAt <= 0 || System.currentTimeMillis() - lastFailAt > 65 * 60 * 1000L;
        }

        FailCounterSnapshot toSnapshot() {
            FailCounterSnapshot s = new FailCounterSnapshot();
            s.count = count.get();
            s.lastFailAt = lastFailAt;
            s.lockUntil = lockUntil;
            s.sources = new ArrayList<>(sources);
            return s;
        }

        static FailCounter fromSnapshot(FailCounterSnapshot s) {
            FailCounter c = new FailCounter();
            c.count.set(Math.max(0, s.count));
            c.lastFailAt = s.lastFailAt;
            c.lockUntil = s.lockUntil;
            if (s.sources != null) {
                s.sources.forEach(src -> {
                    if (src != null && c.sources.size() < 8) c.sources.add(src);
                });
            }
            return c;
        }
    }

    /** FailCounter 的 JSON 持久化 DTO（避免直接序列化 AtomicInteger/Set） */
    private static final class FailCounterSnapshot {
        public int count;
        public long lastFailAt;
        public long lockUntil;
        public List<String> sources;
    }
}
