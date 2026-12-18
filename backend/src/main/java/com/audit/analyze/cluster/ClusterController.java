package com.audit.analyze.cluster;

import com.audit.common.Result;
import com.audit.entity.ClusterNode;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/** 分布式部署节点集中管理 */
@Tag(name = "分布式节点", description = "节点注册、心跳与集中监控")
@RestController
@RequestMapping("/cluster")
@RequiredArgsConstructor
public class ClusterController {

    private final ClusterService service;

    @Operation(summary = "节点列表")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','SYS_ADMIN')")
    @GetMapping("/nodes")
    public Result<Object> nodes() { return Result.ok(service.nodes()); }

    @Operation(summary = "节点总览")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','SYS_ADMIN')")
    @GetMapping("/summary")
    public Result<Map<String, Object>> summary() { return Result.ok(service.summary()); }

    @Operation(summary = "注册/编辑节点")
    @PostMapping("/nodes/save")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','SYS_ADMIN')")
    public Result<Void> save(@RequestBody ClusterNode node) {
        String err = service.save(node);
        return err == null ? Result.ok() : Result.fail(400, err);
    }

    @Operation(summary = "删除节点")
    @DeleteMapping("/nodes/{id}")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    public Result<Void> delete(@PathVariable Long id) {
        return service.delete(id) ? Result.ok() : Result.fail(404, "节点不存在");
    }

    @Operation(summary = "心跳上报（节点使用管理端令牌）")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','SYS_ADMIN')")
    @PostMapping("/heartbeat")
    public Result<Map<String, Object>> heartbeat(@RequestBody Map<String, Object> body) {
        String code = body.get("nodeCode") == null ? "" : String.valueOf(body.get("nodeCode"));
        Integer cpu = body.get("cpuUsage") instanceof Number n ? n.intValue() : null;
        Integer memory = body.get("memoryUsage") instanceof Number n ? n.intValue() : null;
        Long logs = body.get("logCount") instanceof Number n ? n.longValue() : null;
        String detail = body.get("detail") == null ? null : String.valueOf(body.get("detail"));
        return Result.ok(service.heartbeat(code, cpu, memory, logs, detail));
    }

    @Operation(summary = "心跳历史")
    @PreAuthorize("hasAnyRole('ADMIN','AUDITOR','OPERATOR','SYS_ADMIN')")
    @GetMapping("/heartbeats")
    public Result<Object> heartbeats(@RequestParam(required = false) String nodeCode,
                                     @RequestParam(defaultValue = "100") int limit) {
        return Result.ok(service.heartbeats(nodeCode, limit));
    }
}
