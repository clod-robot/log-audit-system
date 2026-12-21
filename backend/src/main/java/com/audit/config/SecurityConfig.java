package com.audit.config;

import com.audit.entity.SysUser;
import com.audit.mapper.SysUserMapper;
import com.audit.security.DataScopeContext;
import com.audit.security.DataScopeResolver;
import com.audit.security.SessionIdleService;
import com.audit.security.TokenBlacklistService;
import com.audit.service.RuntimeSettings;
import com.audit.utils.JwtUtil;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Spring Security + JWT 配置
 * 安全修复：CORS 白名单化、方法级鉴权、Swagger 可关闭、JWT 异常静默处理
 * <p>2026-11-30 回退可信 IP 访问控制：按用户要求撤销 IP 白名单拦截
 * （源网 NAT 场景下按 IP 准入不可靠且存在误锁风险），ClientIpResolver
 * 保留供登录锁定/操作日志/网络管理使用。</p>
 */
@Slf4j
@Configuration
@EnableWebSecurity
@EnableMethodSecurity
@RequiredArgsConstructor
public class SecurityConfig {

    private final JwtUtil jwtUtil;
    private final TokenBlacklistService tokenBlacklistService;
    /** 30 分钟无请求自动失效（服务端权威校验，前端超时仅作体验层） */
    private final SessionIdleService sessionIdleService;
    /** 角色以服务端数据库为准，令牌中的 role claim 仅兼容旧客户端，不作为授权依据 */
    private final SysUserMapper userMapper;
    /** 数据范围解析：每请求写入 DataScopeContext，供查询层做行级过滤（分级分权数据面落地） */
    private final DataScopeResolver dataScopeResolver;
    /** 运行时配置：CORS/API 文档等安全项以 DB 配置为准（重启不丢，CORS 支持热更新） */
    private final RuntimeSettings runtimeSettings;

    @Bean
    public BCryptPasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    /** JWT 认证过滤器 */
    @Bean
    public OncePerRequestFilter jwtFilter() {
        return new OncePerRequestFilter() {
            @Override
            protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                            FilterChain chain) throws ServletException, IOException {
                authenticate(request);
                try {
                    chain.doFilter(request, response);
                } finally {
                    // 线程复用防护：请求结束必须清理范围上下文，避免串号
                    DataScopeContext.clear();
                }
            }

            /** 解析 Bearer 令牌并写入认证上下文；令牌无效时不写，交给后续鉴权返回 401 */
            private void authenticate(HttpServletRequest request) {
                String auth = request.getHeader("Authorization");
                if (auth == null || !auth.startsWith("Bearer ")
                        || SecurityContextHolder.getContext().getAuthentication() != null) {
                    return;
                }
                String token = auth.substring(7).trim();
                io.jsonwebtoken.Claims claims = jwtUtil.parseOrNull(token);
                String sessionKey = claims == null ? tokenBlacklistService.keyOf(token, null)
                        : tokenBlacklistService.keyOf(token, claims);
                boolean idleExpired = claims != null && sessionIdleService.isIdleExpired(sessionKey, claims);
                if (idleExpired) {
                    // 空闲超时后立即吊销令牌，避免旧令牌被再次使用
                    tokenBlacklistService.revoke(token, claims);
                }
                // 受限用途令牌（MFA 待验证 / 强制绑定 MFA / 强制改密）只能访问各自的接口白名单，
                // 绝不能凭它访问任何业务接口
                if (claims != null) {
                    String purpose = jwtUtil.purposeOf(claims);
                    if (purpose != null && !purpose.isBlank() && !restrictedPurposeAllowed(purpose, request)) {
                        return;
                    }
                }
                if (claims == null || claims.getSubject() == null || claims.getSubject().isBlank()
                        || tokenBlacklistService.isRevoked(token, claims) || idleExpired) {
                    return;
                }
                // 改密/管理员重置密码/停用账号后的用户级吊销：该时刻之前签发的令牌全部失效
                if (tokenBlacklistService.isSessionRevoked(claims.getSubject(), jwtUtil.issuedAtMs(claims))) {
                    return;
                }
                // 安全修复：不再信任令牌里的 role claim。JWT 密钥泄露时攻击者可离线签发 ADMIN
                // 令牌，因此每次请求都从数据库读取当前角色/状态，用户被降级或禁用后立即生效。
                SysUser user = userMapper.selectByUsername(claims.getSubject());
                if (user == null || (user.getStatus() != null && user.getStatus() == 0)) {
                    return;
                }
                String role = user.getRole() == null || user.getRole().isBlank()
                        ? "VIEWER" : user.getRole().trim().toUpperCase();
                List<GrantedAuthority> authorities = List.of(new SimpleGrantedAuthority("ROLE_" + role));
                var authToken = new UsernamePasswordAuthenticationToken(claims.getSubject(), null, authorities);
                SecurityContextHolder.getContext().setAuthentication(authToken);
                // 分级分权数据面：解析数据范围写入请求上下文（查询层据此做行级过滤）
                // 复用上面已查出的 user，避免解析器重复查询用户表
                try {
                    String scope = dataScopeResolver.resolve(user);
                    DataScopeContext.set(new DataScopeContext.Info(
                            user.getUsername(), role, scope, user.getNodeCode()));
                } catch (Exception e) {
                    // 范围解析失败按最小权限处理：按 SELF 收敛，绝不退化为全量可见
                    DataScopeContext.set(new DataScopeContext.Info(
                            user.getUsername(), role, "SELF", user.getNodeCode()));
                }
            }
        };
    }

    /**
     * 阻止 Spring Boot 把上面的 Filter @Bean 再次注册到 Servlet 容器。
     * <p>
     * Filter 类型 @Bean 会被 ServletContextInitializerBeans 自动注册一次，再经
     * {@code addFilterBefore} 进入 Security 链一次，导致每个请求执行两遍过滤器。
     * 这里用 setEnabled(false) 关闭容器注册，只保留 Security 链中的唯一一次。
     */
    @Bean
    public FilterRegistrationBean<OncePerRequestFilter> jwtFilterRegistration(OncePerRequestFilter jwtFilter) {
        FilterRegistrationBean<OncePerRequestFilter> registration = new FilterRegistrationBean<>(jwtFilter);
        registration.setEnabled(false);
        return registration;
    }


    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            .csrf(csrf -> csrf.disable()) // 无状态 Bearer Token 模式，Token 不随 Cookie 自动携带
            .cors(cors -> cors.configurationSource(corsConfigurationSource()))
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .headers(h -> h
                    .frameOptions(f -> f.deny())
                    .contentTypeOptions(c -> {})
                    .referrerPolicy(r -> r.policy(
                            org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER)))
            .exceptionHandling(e -> e
                    .authenticationEntryPoint((req, res, ex) -> writeJson(res, 401, "未认证或登录已过期"))
                    .accessDeniedHandler((req, res, ex) -> writeJson(res, 403, "无权访问")))
            .authorizeHttpRequests(auth -> {
                auth.requestMatchers(HttpMethod.OPTIONS, "/**").permitAll();
                // 蓝绿发布健康探针：仅本地回环可达（nginx 不对外暴露 /health），必须免认证
                auth.requestMatchers("/health", "/health/**").permitAll();
                // 运行指标（Prometheus 抓取）：访问控制（Bearer 令牌/仅回环）在 PrometheusMetricsController 内完成
                auth.requestMatchers(HttpMethod.GET, "/metrics").permitAll();
                auth.requestMatchers("/auth/login", "/auth/captcha", "/auth/lock-status",
                        "/auth/mfa/verify").permitAll();
                // Agent 自注册/心跳/上报与 HTTP 推送接入：使用独立令牌鉴权，无需管理端 JWT
                auth.requestMatchers("/agent/register", "/agent/heartbeat", "/agent/logs", "/agent/config").permitAll();
                auth.requestMatchers("/ingest/**").permitAll();
                // SSE 无法携带 Authorization 头：先用 Bearer Token 换取 60 秒一次性票据，再以 ?ticket= 建连
                auth.requestMatchers(HttpMethod.GET, "/sse/dashboard").permitAll();
                boolean apiDocsPublic = runtimeSettings.getBool("audit.api-docs-public", false);
                if (apiDocsPublic) {
                    auth.requestMatchers("/swagger-ui/**", "/v3/api-docs/**", "/doc.html", "/swagger-resources/**").permitAll();
                } else {
                    auth.requestMatchers("/swagger-ui/**", "/v3/api-docs/**", "/doc.html", "/swagger-resources/**").denyAll();
                }
                // 写操作按角色最小权限约束，其余接口需认证（方法级 @PreAuthorize 做更细控制）
                auth.requestMatchers(HttpMethod.DELETE, "/assets/**").hasRole("ADMIN");
                auth.requestMatchers(HttpMethod.DELETE, "/rules/**").hasAnyRole("ADMIN", "SEC_ADMIN");
                auth.requestMatchers(HttpMethod.DELETE, "/cloud/**").hasAnyRole("ADMIN", "SYS_ADMIN");
                // 采集接入运维属系统管理员职责：审计员只读，不得保存/启停数据源、编排规则或触发云端发现
                auth.requestMatchers(HttpMethod.DELETE, "/collect/**").hasAnyRole("ADMIN", "SYS_ADMIN");
                auth.requestMatchers(HttpMethod.POST, "/rules/**").hasAnyRole("ADMIN", "SEC_ADMIN");
                auth.requestMatchers(HttpMethod.PUT, "/rules/**").hasAnyRole("ADMIN", "SEC_ADMIN");
                auth.requestMatchers(HttpMethod.POST, "/assets/**").hasAnyRole("ADMIN", "AUDITOR");
                auth.requestMatchers(HttpMethod.POST, "/reports/generate", "/reports/export")
                        .hasAnyRole("ADMIN", "AUDITOR", "AUDIT_ADMIN");
                auth.requestMatchers(HttpMethod.POST, "/cloud/**").hasAnyRole("ADMIN", "SYS_ADMIN");
                auth.requestMatchers(HttpMethod.PUT, "/cloud/**").hasAnyRole("ADMIN", "SYS_ADMIN");
                // /collect/datasources/identify 为 POST 只读能力，放行 OPERATOR；其余写接口由方法级注解收口
                auth.requestMatchers(HttpMethod.POST, "/collect/**")
                        .hasAnyRole("ADMIN", "AUDITOR", "OPERATOR", "SYS_ADMIN");
                auth.requestMatchers(HttpMethod.PUT, "/collect/**").hasAnyRole("ADMIN", "SYS_ADMIN");
                auth.requestMatchers(HttpMethod.PUT, "/alerts/**").hasAnyRole("ADMIN", "AUDITOR");
                auth.requestMatchers("/storage/**", "/normalize/**").hasRole("ADMIN");
                auth.anyRequest().authenticated();
            })
            .addFilterBefore(jwtFilter(), UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }

    /**
     * 受限用途令牌的接口白名单（路径已去掉 context-path）。
     * <ul>
     *   <li>{@code pwd-change}：仅允许改密与登出</li>
     *   <li>{@code mfa-setup}：仅允许完成 MFA 绑定所需的接口与登出</li>
     *   <li>{@code mfa-pending} 等其余用途：不允许访问任何接口（由对应接口从请求体自行校验）</li>
     * </ul>
     */
    private static boolean restrictedPurposeAllowed(String purpose, HttpServletRequest request) {
        String uri = request.getRequestURI();
        String ctx = request.getContextPath();
        if (ctx != null && !ctx.isEmpty() && uri != null && uri.startsWith(ctx)) {
            uri = uri.substring(ctx.length());
        }
        if (uri == null) {
            return false;
        }
        return switch (purpose) {
            case "pwd-change" -> uri.equals("/auth/password/change") || uri.equals("/auth/logout");
            case "mfa-setup" -> uri.equals("/auth/mfa/setup") || uri.equals("/auth/mfa/enable")
                    || uri.equals("/auth/mfa/status") || uri.equals("/auth/logout");
            default -> false;
        };
    }

    /** 统一输出 JSON 错误，避免 Spring 默认 HTML 错误页/空响应导致前端无法识别 */
    private static void writeJson(HttpServletResponse response, int status, String message) throws IOException {
        response.setStatus(status);
        response.setCharacterEncoding("UTF-8");
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write("{\"code\":" + status + ",\"message\":\"" + message + "\",\"data\":null}");
    }

    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        // 动态配置源：按「当前允许来源」字符串缓存，配置变化时自动重建，实现保存即生效
        return request -> currentCorsConfiguration();
    }

    /** CORS 配置缓存：避免每个请求重复解析字符串 */
    private volatile String corsCacheKey;
    private volatile CorsConfiguration corsCache;

    private CorsConfiguration currentCorsConfiguration() {
        String allowedOrigins = runtimeSettings.get("audit.cors.allowed-origins",
                "http://localhost:5173,http://127.0.0.1:5173");
        CorsConfiguration cached = corsCache;
        if (cached != null && allowedOrigins.equals(corsCacheKey)) {
            return cached;
        }
        synchronized (this) {
            if (corsCache == null || !allowedOrigins.equals(corsCacheKey)) {
                // 先发布配置再发布 key，避免读线程看到「新 key + 旧配置」
                corsCache = buildCorsConfiguration(allowedOrigins);
                corsCacheKey = allowedOrigins;
            }
            return corsCache;
        }
    }

    private CorsConfiguration buildCorsConfiguration(String allowedOrigins) {
        CorsConfiguration c = new CorsConfiguration();
        List<String> origins = Arrays.stream(allowedOrigins.split(","))
                .map(String::trim).filter(s -> !s.isEmpty()).collect(Collectors.toList());
        c.setAllowedOriginPatterns(origins);      // 精确白名单，不再使用 "*"
        c.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "OPTIONS"));
        c.setAllowedHeaders(List.of("Authorization", "Content-Type", "Accept", "X-Requested-With",
                "X-Ingest-Token", "X-Agent-Id", "X-Agent-Token"));
        c.setAllowCredentials(false);             // Bearer Token 模式不需要携带 Cookie
        c.setMaxAge(3600L);
        return c;
    }
}
