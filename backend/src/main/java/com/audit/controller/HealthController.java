package com.audit.controller;

import com.audit.common.Result;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataAccessException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 轻量健康探针（蓝绿发布用）
 *
 * <p>不引入 spring-boot-starter-actuator（离线环境缺对应版本），用一个零额外依赖的
 * 端点提供等价探针能力：/api/health/live 只判进程存活（永不失败），/api/health/ready
 * 判 DB + Redis 依赖是否就绪。蓝绿脚本先探 live 再探 ready，全部 UP 才切流。</p>
 */
@Slf4j
@Tag(name = "健康检查", description = "蓝绿发布探针")
@RestController
@RequestMapping("/health")
@RequiredArgsConstructor
public class HealthController {

    private final JdbcTemplate jdbcTemplate;
    private final StringRedisTemplate redis;

    @Operation(summary = "存活探针（只判进程，不做依赖探测）")
    @GetMapping("/live")
    public ResponseEntity<Map<String, Object>> live() {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("status", "UP");
        data.put("ts", System.currentTimeMillis());
        return ResponseEntity.ok(data);
    }

    @Operation(summary = "就绪探针（探测 DB 与 Redis）")
    @GetMapping("/ready")
    public ResponseEntity<Map<String, Object>> ready() {
        Map<String, Object> data = new LinkedHashMap<>();
        boolean db = probeDb();
        boolean cache = probeRedis();
        boolean up = db && cache;
        data.put("status", up ? "UP" : "DOWN");
        data.put("db", db ? "UP" : "DOWN");
        data.put("redis", cache ? "UP" : "DOWN");
        data.put("ts", System.currentTimeMillis());
        return ResponseEntity.status(up ? HttpStatus.OK : HttpStatus.SERVICE_UNAVAILABLE).body(data);
    }

    /** 兼容习惯路径：/api/health 等价于 ready */
    @GetMapping
    public ResponseEntity<Map<String, Object>> health() {
        return ready();
    }

    private boolean probeDb() {
        try {
            Integer one = jdbcTemplate.queryForObject("SELECT 1", Integer.class);
            return one != null && one == 1;
        } catch (DataAccessException e) {
            log.warn("健康探针 DB 不可用: {}", e.getMessage());
            return false;
        }
    }

    private boolean probeRedis() {
        try {
            // 一次往返即可确认连通性：能返回（无论 true/false）说明 Redis 可用；连不上会抛异常
            redis.hasKey("__logaudit_health_probe__");
            return true;
        } catch (RuntimeException e) {
            log.warn("健康探针 Redis 不可用: {}", e.getMessage());
            return false;
        }
    }
}
