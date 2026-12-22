package com.audit.controller;

import com.audit.common.Result;
import com.audit.search.pipe.PipeEngine;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * R5 类 SPL 管道检索接口。沿用 /logs 的鉴权与数据范围，双引擎返回同一结构。
 */
@Tag(name = "管道检索", description = "类 SPL 管道分析（MySQL / Elasticsearch 双引擎等价）")
@RestController
@RequestMapping("/logs")
@RequiredArgsConstructor
public class PipeController {

    private final PipeEngine pipeEngine;

    @Operation(summary = "类 SPL 管道检索",
            description = "语法: search <字段><op><值> | where ... | stats count|sum|avg|min|max(<字段>) by <字段> "
                    + "| sort <字段> [asc|desc] | top <N> by <字段> | head <N>；字段限白名单，时间范围/扫描行数有上限")
    @PreAuthorize("hasAnyRole('ADMIN','SEC_ADMIN','AUDITOR','AUDIT_ADMIN')")
    @PostMapping("/pipe")
    public Result<?> pipe(@RequestBody Map<String, Object> body) {
        String statement = body == null ? null : String.valueOf(body.get("pipe") == null ? "" : body.get("pipe"));
        @SuppressWarnings("unchecked")
        Map<String, Object> query = body == null || !(body.get("query") instanceof Map<?, ?> m)
                ? Map.of() : (Map<String, Object>) m;
        try {
            return Result.ok(pipeEngine.execute(statement, query));
        } catch (IllegalArgumentException e) {
            return Result.fail(400, e.getMessage());
        }
    }
}
