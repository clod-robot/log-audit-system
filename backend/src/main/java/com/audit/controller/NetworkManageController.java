package com.audit.controller;

import com.audit.common.Result;
import com.audit.service.NetworkManageService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * 网络管理（网卡 / 诊断），仅管理员与系统管理员。
 *
 * <p>2026-11-30 新增：识别服务器网口并支持修改网口 IP（netplan 持久化同步到实体机），
 * 提供 ping / 路由追踪诊断工具。命令一律参数数组执行并白名单校验，杜绝注入。</p>
 */
@Slf4j
@Tag(name = "网络管理")
@RestController
@RequestMapping("/network")
@RequiredArgsConstructor
@PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
public class NetworkManageController {

    private final NetworkManageService networkManageService;

    @Operation(summary = "网卡与路由列表", description = "ip -j addr / ip -j route 实时读取实体机")
    @GetMapping("/interfaces")
    public Result<Map<String, Object>> interfaces() {
        return Result.ok(networkManageService.listInterfaces());
    }

    @Operation(summary = "设置网口 IP", description = "立即生效并写入 netplan 持久化到实体机，失败自动回退备份")
    @PostMapping("/interface/apply")
    public Result<Map<String, Object>> applyInterfaceIp(@RequestParam String ifname,
                                                        @RequestParam String ip,
                                                        @RequestParam int prefix,
                                                        @RequestParam(required = false) String gateway) {
        try {
            Map<String, Object> out = networkManageService.applyInterfaceIp(ifname, ip, prefix, gateway);
            log.info("网口 IP 配置: {}={}={} 网关={} 结果={}", ifname, ip, prefix, gateway, out.get("applied"));
            return Result.ok(out);
        } catch (IllegalArgumentException e) {
            return Result.fail(400, e.getMessage());
        }
    }

    @Operation(summary = "ping 连通性诊断", description = "4 个探测包，目标仅允许域名/IP 字符")
    @PostMapping("/diag/ping")
    public Result<Map<String, Object>> ping(@RequestParam String target) {
        try {
            return Result.ok(networkManageService.ping(target));
        } catch (IllegalArgumentException e) {
            return Result.fail(400, e.getMessage());
        }
    }

    @Operation(summary = "路由追踪", description = "traceroute（未安装时回退 tracepath），最多 15 跳")
    @PostMapping("/diag/traceroute")
    public Result<Map<String, Object>> traceroute(@RequestParam String target) {
        try {
            return Result.ok(networkManageService.traceroute(target));
        } catch (IllegalArgumentException e) {
            return Result.fail(400, e.getMessage());
        }
    }
}
