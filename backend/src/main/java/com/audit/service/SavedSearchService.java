package com.audit.service;

import com.audit.common.PageResult;
import com.audit.entity.SavedSearch;
import com.audit.mapper.SavedSearchMapper;
import com.audit.mybatis.IdGen;
import com.audit.search.pipe.PipeEngine;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.Map;

/** R5 保存的检索：新建、改名、删除、列表、立即执行。 */
@Service
@RequiredArgsConstructor
public class SavedSearchService {

    private static final ObjectMapper JSON = new ObjectMapper();

    private final SavedSearchMapper mapper;
    private final PipeEngine pipeEngine;

    public SavedSearch create(String name, String pipeQuery, String queryJson, String owner) {
        if (name == null || name.isBlank() || name.trim().length() > 100) {
            throw new IllegalArgumentException("检索名称必须为 1~100 字符");
        }
        pipeEngine.validate(pipeQuery);
        Map<String, Object> parsed = parseQuery(queryJson);
        SavedSearch e = new SavedSearch();
        e.setId(IdGen.nextId());
        e.setName(name.trim());
        e.setPipeQuery(pipeQuery.trim());
        e.setQueryJson(JSON.valueToTree(parsed).toString());
        e.setCreatedBy(owner == null ? "unknown" : owner);
        LocalDateTime now = LocalDateTime.now();
        e.setCreateTime(now);
        e.setUpdateTime(now);
        e.setDeleted(0);
        mapper.insert(e);
        return e;
    }

    public PageResult<SavedSearch> list(long page, long size) {
        long offset = Math.max(0, (page - 1) * size);
        return PageResult.of(mapper.selectPage(offset, size), mapper.countAll(), page, size);
    }

    public SavedSearch rename(Long id, String name) {
        SavedSearch e = require(id);
        if (name == null || name.isBlank() || name.trim().length() > 100) {
            throw new IllegalArgumentException("检索名称必须为 1~100 字符");
        }
        e.setName(name.trim());
        e.setUpdateTime(LocalDateTime.now());
        mapper.updateById(e);
        return e;
    }

    public boolean delete(Long id) {
        require(id);
        return mapper.deleteById(id) > 0;
    }

    /** 立即执行：沿用保存时的基础检索条件（含创建时的数据范围语义，执行时再按当前用户注入范围） */
    public Object execute(Long id) {
        SavedSearch e = require(id);
        return pipeEngine.execute(e.getPipeQuery(), parseQuery(e.getQueryJson()));
    }

    public SavedSearch require(Long id) {
        if (id == null) throw new IllegalArgumentException("缺少检索 ID");
        SavedSearch e = mapper.selectById(id);
        if (e == null) throw new IllegalArgumentException("保存的检索不存在");
        return e;
    }

    private Map<String, Object> parseQuery(String json) {
        if (json == null || json.isBlank()) return Map.of();
        try {
            Map<String, Object> m = JSON.readValue(json, new TypeReference<Map<String, Object>>() {
            });
            return m == null ? Map.of() : m;
        } catch (Exception e) {
            throw new IllegalArgumentException("检索条件 JSON 非法: " + e.getMessage());
        }
    }
}
