package com.audit.collector.core;

import com.audit.collector.model.CollectProtocol;
import com.audit.entity.SysConfig;
import com.audit.mapper.SysConfigMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

/**
 * 被动接收协议的监听端口解析器。
 * <p>
 * 修复「前端改端口后引擎不同步」问题：接入协议页保存的端口落在 sys_config
 * （键 collect.protocol.{CODE}.port 及 netty.syslog.*-port），本解析器在接收器
 * 启动与动态重绑时优先读库，读不到或非法时回落 application.yml 默认值。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class ReceiverPortResolver {

    private final SysConfigMapper configMapper;

    /**
     * 解析协议当前生效端口：设置中心共用键优先，其次协议键，最后回落 yml 配置值。
     *
     * <p>优先级修复：原实现协议键优先，而「设置中心」只写 netty.syslog.*-port、
     * 「接入协议」页同时写两个键；一旦两键历史值不一致，前端展示的是设置中心值、
     * 引擎却按协议键绑定，表现为「前端改了端口但引擎没变」。
     * 现统一以设置中心键为准（该键也正是 UI 展示值），并有双写兜底。</p>
     */
    public int resolvePort(CollectProtocol protocol, int fallback, String nettyConfigKey) {
        for (String key : new String[]{nettyConfigKey, protocol.portConfigKey()}) {
            if (key == null) {
                continue;
            }
            Integer port = readPort(key);
            if (port != null) {
                return port;
            }
        }
        return fallback;
    }

    /** 解析 Syslog 绑定地址（sys_config 覆盖优先，回落 yml/env） */
    public String resolveBindAddress(String fallback) {
        try {
            SysConfig row = configMapper.selectByKey("netty.syslog.bind-address");
            if (row != null && row.getConfigValue() != null && !row.getConfigValue().isBlank()) {
                return row.getConfigValue().trim();
            }
        } catch (Exception e) {
            log.warn("读取绑定地址配置失败，回落默认值: {}", e.getMessage());
        }
        return fallback;
    }

    /** 解析 Syslog 可信源白名单（sys_config 覆盖优先，回落 yml/env；空串=不限制） */
    public String resolveAllowedSources(String fallback) {
        try {
            SysConfig row = configMapper.selectByKey("netty.syslog.allowed-sources");
            if (row != null && row.getConfigValue() != null) {
                return row.getConfigValue().trim();
            }
        } catch (Exception e) {
            log.warn("读取可信源白名单配置失败，回落默认值: {}", e.getMessage());
        }
        return fallback == null ? "" : fallback;
    }

    private Integer readPort(String key) {
        try {
            SysConfig row = configMapper.selectByKey(key);
            if (row == null || row.getConfigValue() == null || row.getConfigValue().isBlank()) {
                return null;
            }
            int port = Integer.parseInt(row.getConfigValue().trim());
            if (port < 1 || port > 65535) {
                log.warn("sys_config 端口配置非法，忽略: {}={}", key, row.getConfigValue());
                return null;
            }
            return port;
        } catch (Exception e) {
            log.warn("读取端口配置失败（{}），回落默认值: {}", key, e.getMessage());
            return null;
        }
    }
}
