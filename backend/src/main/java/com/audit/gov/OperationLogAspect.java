package com.audit.gov;

import com.audit.entity.OperationLog;
import com.audit.mapper.OperationLogMapper;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.annotation.Around;
import org.aspectj.lang.annotation.Aspect;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.util.ContentCachingRequestWrapper;

import com.audit.mybatis.IdGen;
import jakarta.annotation.PreDestroy;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.LongAdder;

/**
 * 操作日志切面（三权分立监督面）：拦截全部写操作（POST/PUT/DELETE），异步落库。
 *
 * <p>审计管理员（AUDIT_ADMIN）据此监督系统管理员与安全管理员的每一次操作。
 * 设计要点：
 * <ul>
 *   <li>异步单线程写入：业务请求不被审计写库阻塞；队列满时降级丢弃并计数（保业务不保日志瞬时洪峰）</li>
 *   <li>参数脱敏：password/token/secret 等字段掩码后再落库</li>
 *   <li>只增不删：故意不提供任何删除路径，保证审计链完整</li>
 * </ul>
 */
@Slf4j
@Aspect
@Component
public class OperationLogAspect {

    private static final int MAX_PARAM_LEN = 2000;
    /** 有界队列：原实现 newSingleThreadExecutor 的队列无界，洪峰时存在 OOM 风险 */
    private static final int MAX_QUEUE = 10_000;
    private static final int WRITE_BATCH = 100;
    private static final long WRITE_INTERVAL_MS = 500L;
    private static final String[] SENSITIVE = {"password", "passwd", "pwd", "secret", "token", "accesskey"};

    private final OperationLogMapper operationLogMapper;
    private final ObjectMapper objectMapper;

    /** 有界队列 + 单写线程批量落库：保持操作顺序，同时把 N 次 INSERT 合并为一次 */
    private final BlockingQueue<OperationLog> queue = new ArrayBlockingQueue<>(MAX_QUEUE);
    private final LongAdder dropped = new LongAdder();
    private volatile boolean running = true;
    private final Thread writer;

    public OperationLogAspect(OperationLogMapper operationLogMapper, ObjectMapper objectMapper) {
        this.operationLogMapper = operationLogMapper;
        this.objectMapper = objectMapper;
        this.writer = new Thread(this::drainWrites, "op-log-writer");
        this.writer.setDaemon(true);
        this.writer.start();
    }

    /** 拦截所有控制器的写操作（GET 不记：审计关注的是"改了什么"） */
    @Around("execution(* com.audit..controller..*(..)) || execution(* com.audit.analyze..*Controller.*(..)) "
            + "|| execution(* com.audit.collector.controller..*(..)) || execution(* com.audit.gov..*Controller.*(..))")
    public Object around(ProceedingJoinPoint pjp) throws Throwable {
        long begin = System.currentTimeMillis();
        Throwable error = null;
        try {
            return pjp.proceed();
        } catch (Throwable t) {
            error = t;
            throw t;
        } finally {
            long cost = (int) Math.min(Integer.MAX_VALUE, System.currentTimeMillis() - begin);
            record(pjp, cost, error);
        }
    }

    private void record(ProceedingJoinPoint pjp, long costMs, Throwable error) {
        try {
            ServletRequestAttributes attrs =
                    (ServletRequestAttributes) RequestContextHolder.getRequestAttributes();
            if (attrs == null) {
                return; // 非 HTTP 上下文（内部调用）不记录
            }
            HttpServletRequest req = attrs.getRequest();
            String method = req.getMethod();
            if ("GET".equalsIgnoreCase(method) || "OPTIONS".equalsIgnoreCase(method)) {
                return;
            }

            OperationLog op = new OperationLog();
            Authentication auth = SecurityContextHolder.getContext().getAuthentication();
            if (auth != null && auth.isAuthenticated() && !"anonymousUser".equals(auth.getPrincipal())) {
                op.setUsername(auth.getName());
                op.setRole(auth.getAuthorities().stream().findFirst()
                        .map(GrantedAuthority::getAuthority).orElse(null));
            } else {
                op.setUsername("anonymous");
            }
            op.setHttpMethod(method.toUpperCase());
            String uri = req.getRequestURI();
            if (req.getQueryString() != null && !req.getQueryString().isBlank()) {
                uri = uri + "?" + req.getQueryString();
            }
            op.setUri(truncate(uri, 200));
            op.setParams(truncate(extractParams(req), MAX_PARAM_LEN));
            op.setClientIp(clientIp(req));
            op.setCostMs((int) costMs);
            op.setCreateTime(LocalDateTime.now());

            // 结果：业务码取 HTTP 状态（控制器异常由全局处理器转为 401/403/500），异常时按 500 记
            int httpStatus = attrs.getResponse() == null ? 200 : attrs.getResponse().getStatus();
            op.setHttpStatus(httpStatus);
            int bizCode = error != null ? 500 : (httpStatus >= 400 ? httpStatus : 200);
            op.setResultCode(bizCode);
            op.setSuccess(bizCode == 200 ? 1 : 0);

            submit(op);
        } catch (Exception e) {
            log.debug("操作日志采集失败: {}", e.getMessage());
        }
    }

    private void submit(OperationLog op) {
        if (!queue.offer(op)) {
            dropped.increment();
            long total = dropped.sum();
            if (total % 100 == 1) {
                log.warn("操作日志队列饱和，已累计丢弃 {} 条", total);
            }
        }
    }

    /** 后台批量写：最多攒 100 条或 500ms 落库一次 */
    private void drainWrites() {
        List<OperationLog> batch = new ArrayList<>(WRITE_BATCH);
        while (running || !queue.isEmpty()) {
            try {
                batch.clear();
                OperationLog first = queue.poll(WRITE_INTERVAL_MS, TimeUnit.MILLISECONDS);
                if (first == null) {
                    continue;
                }
                batch.add(first);
                queue.drainTo(batch, WRITE_BATCH - 1);
                persistBatch(batch);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            } catch (Exception e) {
                log.debug("操作日志后台写入异常: {}", e.getMessage());
            }
        }
        List<OperationLog> rest = new ArrayList<>();
        queue.drainTo(rest);
        if (!rest.isEmpty()) {
            persistBatch(rest);
        }
    }

    private void persistBatch(List<OperationLog> batch) {
        long[] ids = IdGen.nextIds(batch.size());
        for (int i = 0; i < batch.size(); i++) {
            OperationLog op = batch.get(i);
            if (op.getId() == null) {
                op.setId(ids[i]);
            }
        }
        try {
            operationLogMapper.insertBatch(batch);
        } catch (Exception e) {
            log.debug("操作日志批量写入失败，降级逐条写入: {}", e.getMessage());
            for (OperationLog op : batch) {
                try {
                    operationLogMapper.insert(op);
                } catch (Exception ex) {
                    log.debug("操作日志写库失败: {}", ex.getMessage());
                }
            }
        }
    }

    /** 从缓存请求体/参数中提取并脱敏；请求体过大时只记摘要 */
    private String extractParams(HttpServletRequest request) {
        try {
            Map<String, Object> out = new LinkedHashMap<>();
            request.getParameterMap().forEach((k, v) -> out.put(k, mask(k, v.length > 0 ? v[0] : "")));
            if (request instanceof ContentCachingRequestWrapper wrapper) {
                byte[] buf = wrapper.getContentAsByteArray();
                if (buf.length > 0 && buf.length < 64 * 1024) {
                    String body = new String(buf, StandardCharsets.UTF_8);
                    try {
                        @SuppressWarnings("unchecked")
                        Map<String, Object> json = objectMapper.readValue(body, Map.class);
                        json.keySet().forEach(k -> json.put(k, mask(k, json.get(k))));
                        out.put("__body__", json);
                    } catch (Exception parseIgnored) {
                        out.put("__body__", truncate(body, 300));
                    }
                }
            }
            return objectMapper.writeValueAsString(out);
        } catch (Exception e) {
            return "{}";
        }
    }

    private static Object mask(String key, Object value) {
        String k = key == null ? "" : key.toLowerCase();
        for (String s : SENSITIVE) {
            if (k.contains(s)) {
                return "******";
            }
        }
        return value;
    }

    private static String clientIp(HttpServletRequest req) {
        String xff = req.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) {
            return truncate(xff.split(",")[0].trim(), 64);
        }
        return truncate(req.getRemoteAddr(), 64);
    }

    private static String truncate(String s, int max) {
        if (s == null) {
            return null;
        }
        return s.length() > max ? s.substring(0, max) : s;
    }

    @PreDestroy
    public void shutdown() {
        running = false;
        writer.interrupt();
    }
}
