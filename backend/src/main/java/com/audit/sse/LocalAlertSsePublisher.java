package com.audit.sse;

import lombok.RequiredArgsConstructor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * 主进程（web 角色）告警推送：直接推本进程的 SSE 连接。
 *
 * <p>audit.role 未配置或为 web 时启用，保持原有行为不变。</p>
 */
@Component
@RequiredArgsConstructor
@ConditionalOnProperty(name = "audit.role", havingValue = "web", matchIfMissing = true)
public class LocalAlertSsePublisher implements AlertSsePublisher {

    private final SseEmitterManager sseEmitterManager;

    @Override
    public void pushAlert(Map<String, Object> alert) {
        sseEmitterManager.pushAlert(alert);
    }
}
