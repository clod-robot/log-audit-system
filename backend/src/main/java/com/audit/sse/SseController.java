package com.audit.sse;

import com.audit.common.Result;
import com.audit.security.DataScopeContext;
import com.audit.security.DataScopeResolver;
import com.audit.security.SseTicketService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.util.Map;

/**
 * SSE 实时推送控制器
 * <p>
 * EventSource 无法设置 Authorization 头。前端先携带 Bearer Token 调用 POST /sse/ticket
 * 换取 60 秒、单次消费的随机票据，再通过 ?ticket= 建立连接，避免 JWT 出现在 URL 和访问日志中。
 */
@Tag(name = "SSE实时推送", description = "大屏实时数据流")
@RestController
@RequestMapping("/sse")
@RequiredArgsConstructor
public class SseController {

    private final SseEmitterManager emitterManager;
    private final SseTicketService ticketService;
    private final com.audit.mapper.SysUserMapper userMapper;
    private final DataScopeResolver dataScopeResolver;

    @Operation(summary = "申请 SSE 一次性连接票据（需登录）")
    @PostMapping("/ticket")
    public Result<Map<String, Object>> ticket(Authentication authentication) {
        String username = authentication == null ? "unknown" : authentication.getName();
        return Result.ok(Map.of(
                "ticket", ticketService.issue(username),
                "expiresIn", SseTicketService.TTL_SECONDS));
    }

    @Operation(summary = "订阅大屏实时数据流（EventSource）")
    @GetMapping(value = "/dashboard", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public ResponseEntity<SseEmitter> dashboard(@RequestParam(value = "ticket", required = false) String ticket) {
        // 安全修复：消费票据时取回签发用户名，并复核账号状态——
        // 原实现丢弃用户名，票据在 60 秒窗口内被窃取后，被禁用账号也能建连并接收全量态势。
        String username = ticketService.consume(ticket);
        if (username == null || username.isBlank()) {
            return ResponseEntity.status(401).build();
        }
        com.audit.entity.SysUser u = userMapper.selectByUsername(username);
        if (u == null || (u.getStatus() != null && u.getStatus() == 0)) {
            return ResponseEntity.status(401).build();
        }
        // 修复 P0-4：EventSource 建连时 SecurityContext 不会携带到后续推送线程，
        // 这里把用户的数据范围快照固化到连接上，推送侧按范围裁剪（解析失败按最小权限 SELF）。
        String role = u.getRole() == null || u.getRole().isBlank()
                ? "VIEWER" : u.getRole().trim().toUpperCase();
        String scope;
        try {
            scope = dataScopeResolver.resolve(u);
        } catch (Exception e) {
            scope = "SELF";
        }
        DataScopeContext.Info scopeInfo = new DataScopeContext.Info(
                u.getUsername(), role, scope, u.getNodeCode());
        SseEmitter emitter = emitterManager.createEmitter(scopeInfo);
        if (emitter == null) {
            return ResponseEntity.status(503).build();
        }
        return ResponseEntity.ok(emitter);
    }

    @Operation(summary = "查看当前连接数")
    @PreAuthorize("hasRole('ADMIN')")
    @GetMapping("/clients")
    public Map<String, Object> clients() {
        return Map.of("connectedClients", emitterManager.clientCount());
    }
}
