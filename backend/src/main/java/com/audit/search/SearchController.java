package com.audit.search;

import com.audit.common.Result;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 检索引擎管理接口：查看当前引擎、健康状态；版本B额外提供 ES 索引/分词器管理与蓝绿重建。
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
            m.put("analyzer", props.getEsAnalyzer());
        } else {
            m.put("note", "版本A：纯 MySQL 检索，未部署 ES/Logstash/ClickHouse/MinIO");
        }
        return Result.ok(m);
    }

    /** ES 索引/分词器管理控制器：仅版本B注入 */
    @RestController
    @RequestMapping("/search/es")
    @PreAuthorize("hasAnyRole('ADMIN','SYS_ADMIN')")
    @ConditionalOnProperty(name = "audit.search.engine", havingValue = "elasticsearch")
    public static class EsAdminController {

        private final EsReindexService reindexService;
        private final EsLogIndexWriter indexWriter;
        private final EsIndexManager indexManager;

        public EsAdminController(EsReindexService reindexService, EsLogIndexWriter indexWriter,
                                 EsIndexManager indexManager) {
            this.reindexService = reindexService;
            this.indexWriter = indexWriter;
            this.indexManager = indexManager;
        }

        @Operation(summary = "ES 索引与分词器状态（含重建进度与可选分词器）")
        @GetMapping("/status")
        public Result<Map<String, Object>> esStatus() {
            Map<String, Object> idx = indexManager.status();
            Map<String, Object> m = new LinkedHashMap<>(idx);
            m.putAll(reindexService.status());
            m.put("writer", indexWriter.stats());
            boolean ik = Boolean.TRUE.equals(idx.get("ikInstalled"));
            List<Map<String, Object>> options = new ArrayList<>();
            for (EsAnalyzer a : EsAnalyzer.values()) {
                Map<String, Object> o = new LinkedHashMap<>();
                o.put("value", a.code());
                o.put("label", a.label());
                o.put("requiresIkPlugin", a.requiresIkPlugin());
                o.put("available", !a.requiresIkPlugin() || ik);
                options.add(o);
            }
            m.put("analyzers", options);
            return Result.ok(m);
        }

        @Operation(summary = "【可选修复】从归档历史 + MySQL 近期全量重建 ES 索引（异步）。"
                + "归档回灌历史（365天），MySQL 补尾近期；仍属高成本运维手段，"
                + "正常情况下分词器切换请用 /reanalyze，无需全量重建")
        @PostMapping("/reindex")
        public Result<Map<String, Object>> reindex() {
            return startRebuild(indexManager.effectiveAnalyzer().code());
        }

        @Operation(summary = "切换分词器：只影响新索引（改配置并滚动），历史索引保留原分词器，零重建零停机")
        @PostMapping("/reanalyze")
        public Result<Map<String, Object>> reanalyze(@RequestParam(required = false) String analyzer) {
            String target = (analyzer == null || analyzer.isBlank())
                    ? indexManager.effectiveAnalyzer().code() : analyzer;
            try {
                EsAnalyzer parsed = EsAnalyzer.parse(target);
                String newIndex = indexManager.switchAnalyzer(parsed.code());
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("accepted", true);
                m.put("targetAnalyzer", parsed.code());
                m.put("newIndex", newIndex);
                m.put("message", "分词器已切换，仅影响新索引；历史索引保留原分词器、仍可检索，全程不重建不停服务");
                return Result.ok(m);
            } catch (IllegalArgumentException e) {
                return Result.fail(400, e.getMessage());
            } catch (IllegalStateException e) {
                // IK 插件未安装
                return Result.fail(400, e.getMessage());
            } catch (Exception e) {
                return Result.fail(500, "切换分词器失败: " + e.getMessage());
            }
        }

        private Result<Map<String, Object>> startRebuild(String analyzer) {
            if (reindexService.isRunning()) {
                return Result.fail(409, "已有重建任务在执行中，请等待完成");
            }
            try {
                EsAnalyzer target = EsAnalyzer.parse(analyzer);
                String physical = reindexService.startRebuild(target.code());
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("accepted", true);
                m.put("targetIndex", physical);
                m.put("targetAnalyzer", target.code());
                m.put("message", "重建任务已提交，切换前旧索引持续可用；可通过 GET /api/search/es/status 查看进度");
                return Result.ok(m);
            } catch (IllegalArgumentException e) {
                return Result.fail(400, e.getMessage());
            } catch (IllegalStateException e) {
                return Result.fail(409, e.getMessage());
            }
        }
    }
}
