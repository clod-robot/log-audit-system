package com.audit.service;

import com.audit.entity.SysConfig;
import com.audit.mapper.SysConfigMapper;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 运行时配置快照（系统设置的唯一读入口）
 *
 * <p>背景：原实现中 {@code sys_config} 覆盖值只在「保存动作」时被推送到引擎，
 * 服务重启后引擎回退到 application.yml；DB 直改也不会生效。前端读的是 DB 值、
 * 引擎用的是启动值，造成「前端设置了但后端引擎未更新」。</p>
 *
 * <p>本组件把 sys_config 加载成不可变快照，配置消费方（SecurityConfig / AuthController /
 * 网关类组件）统一从这里取值；{@link #refresh()} 由启动引导与定时任务调用，
 * 实现「持久化即生效 + 重启不丢 + DB 直改可同步」。</p>
 *
 * <p>线程安全：快照整体替换（volatile 引用），读路径无锁；刷新在 synchronized 内完成。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class RuntimeSettings {

    private final SysConfigMapper configMapper;
    private final Environment env;

    /** 当前 DB 覆盖值快照（不可变） */
    private volatile Map<String, String> overrides = Map.of();

    /** 快照版本号：每次刷新自增，便于调用方判断是否需要重新计算派生值 */
    private final AtomicLong version = new AtomicLong();

    @PostConstruct
    public void init() {
        refresh();
    }

    /** 重新加载 sys_config 快照；DB 不可用时保留上一版本，避免启动期抖动把配置清空 */
    public synchronized long refresh() {
        try {
            Map<String, String> snapshot = new HashMap<>(64);
            for (SysConfig config : configMapper.selectAll()) {
                if (config.getConfigKey() != null && config.getConfigValue() != null) {
                    snapshot.put(config.getConfigKey(), config.getConfigValue());
                }
            }
            overrides = Map.copyOf(snapshot);
            long v = version.incrementAndGet();
            log.debug("运行时配置快照已刷新: {} 项, version={}", snapshot.size(), v);
            return v;
        } catch (Exception e) {
            log.warn("运行时配置加载失败，沿用上一版本: {}", e.getMessage());
            return version.get();
        }
    }

    public long version() {
        return version.get();
    }

    /**
     * 取生效值：DB 覆盖优先，其次环境变量/yml。
     *
     * @param key 配置键
     * @param def 两者都不存在时的默认值
     */
    public String get(String key, String def) {
        String value = overrides.get(key);
        if (value != null && !value.isBlank()) {
            return value;
        }
        String envValue = env.getProperty(key);
        return envValue == null || envValue.isBlank() ? def : envValue;
    }

    public String get(String key) {
        return get(key, null);
    }

    public int getInt(String key, int def) {
        String value = get(key, null);
        if (value == null) {
            return def;
        }
        try {
            return Integer.parseInt(value.trim());
        } catch (NumberFormatException e) {
            return def;
        }
    }

    public boolean getBool(String key, boolean def) {
        String value = get(key, null);
        return value == null ? def : Boolean.parseBoolean(value.trim());
    }

    /** 仅返回 DB 覆盖值（不含 yml/env），供「是否被覆盖」展示与变更比对 */
    public Map<String, String> rawOverrides() {
        return overrides;
    }
}
