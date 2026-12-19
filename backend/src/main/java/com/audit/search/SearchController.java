package com.audit.search;

import com.audit.common.Result;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 检索引擎管理接口：查看当前引擎、健康状态；版本B额外提供 ES 索引重建。
 */
@Tag(name = "检索引擎", description = "检索引擎状态与索引管理")
@PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
@RestController
@RequestMapping("/search")
@RequiredArgsConstructor
public class SearchController {

    private final SearchProperties props;
    private final LogSearchEngine searchEngine;
    private final LogIndexWriter indexWriter;

    @Operation(summary = "当前检索引擎状态")
    @GetMapping("/status")
    public Result<Map<String, Object>> status() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("engine", props.getEngine());
        m.put("engineName", searchEngine.engineName());
        m.put("available", searchEngine.isAvailable());
        m.put("writerEngine", indexWriter.engineName());
        if (props.isElasticsearch()) {
            m.put("index", props.getEsIndex());
            m.put("esHosts", props.getEsHosts());
        } else {
            m.put("note", "版本A：纯 MySQL 检索，未部署 ES/Logstash/ClickHouse/MinIO");
        }
        return Result.ok(m);
    }

    /** ES 重建控制器：仅版本B注入 */
    @RestController
    @RequestMapping("/search/es")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @ConditionalOnProperty(name = "audit.search.engine", havingValue = "elasticsearch")
    public static class EsAdminController {

        private final EsReindexService reindexService;
        private final EsLogIndexWriter indexWriter;

        public EsAdminController(EsReindexService reindexService, EsLogIndexWriter indexWriter) {
            this.reindexService = reindexService;
            this.indexWriter = indexWriter;
        }

        @Operation(summary = "ES 索引状态")
        @GetMapping("/status")
        public Result<Map<String, Object>> esStatus() {
            Map<String, Object> m = new LinkedHashMap<>(reindexService.status());
            m.put("writer", indexWriter.stats());
            return Result.ok(m);
        }

        @Operation(summary = "从 MySQL 全量重建 ES 索引")
        @PostMapping("/reindex")
        public Result<Map<String, Object>> reindex() {
            if (reindexService.isRunning()) {
                return Result.fail(409, "已有重建任务在执行中");
            }
            long count = reindexService.reindex();
            return Result.ok(Map.of("reindexed", count));
        }
    }
}
