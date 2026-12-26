package com.audit.service;

import com.audit.common.PageResult;
import com.audit.entity.ScheduledSearch;
import com.audit.entity.ScheduledSearchRun;
import com.audit.mapper.ScheduledSearchMapper;
import com.audit.mapper.ScheduledSearchRunMapper;
import com.audit.mybatis.IdGen;
import com.audit.security.DataScopeHelper;
import com.audit.security.SearchScope;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.scheduling.support.CronExpression;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;

/** R5 定时检索：绑定保存的检索，按 cron 执行并留痕；SEC-04 对象级授权。 */
@Service
@RequiredArgsConstructor
public class ScheduledSearchService {

    private final ScheduledSearchMapper mapper;
    private final ScheduledSearchRunMapper runMapper;
    private final SavedSearchService savedSearchService;

    public ScheduledSearch create(Long savedId, String name, String cron, Integer enabled,
                                  String notifyMode, String owner) {
        savedSearchService.require(savedId);
        LocalDateTime next = nextRun(cron, LocalDateTime.now());
        ScheduledSearch e = new ScheduledSearch();
        e.setId(IdGen.nextId());
        e.setSavedId(savedId);
        e.setName(name == null || name.isBlank() ? "定时检索-" + savedId : name.trim());
        e.setCron(cron.trim());
        e.setEnabled(enabled == null || enabled == 0 ? 0 : 1);
        e.setNotifyMode("ALERT".equalsIgnoreCase(notifyMode) ? "ALERT" : "NONE");
        e.setOwner(owner == null ? "unknown" : owner);
        // SEC-04：持久化创建者范围快照与节点归属
        e.setCreatorScope(SearchScope.currentMode());
        e.setNodeCode(SearchScope.currentNode());
        e.setVersion(0);
        e.setNextRunAt(next);
        e.setDeleted(0);
        LocalDateTime now = LocalDateTime.now();
        e.setCreateTime(now);
        e.setUpdateTime(now);
        mapper.insert(e);
        return e;
    }

    public PageResult<ScheduledSearch> list(long page, long size) {
        long offset = Math.max(0, (page - 1) * size);
        SearchScope.Filter f = SearchScope.filter();
        return PageResult.of(mapper.selectPage(offset, size, f.owner(), f.nodeCode(), f.denyAll()),
                mapper.countAll(f.owner(), f.nodeCode(), f.denyAll()), page, size);
    }

    public ScheduledSearch toggle(Long id, Integer enabled) {
        ScheduledSearch e = require(id);
        e.setEnabled(enabled != null && enabled == 1 ? 1 : 0);
        if (e.getEnabled() == 1) {
            e.setNextRunAt(nextRun(e.getCron(), LocalDateTime.now()));
        }
        e.setUpdateTime(LocalDateTime.now());
        mapper.updateById(e);
        return e;
    }

    public boolean delete(Long id) {
        require(id);
        return mapper.deleteById(id) > 0;
    }

    public PageResult<ScheduledSearchRun> runs(Long id, long page, long size) {
        require(id);
        long offset = Math.max(0, (page - 1) * size);
        List<ScheduledSearchRun> rows = runMapper.selectByScheduled(id, offset, size);
        return PageResult.of(rows, runMapper.countByScheduled(id), page, size);
    }

    public ScheduledSearch require(Long id) {
        if (id == null) throw new IllegalArgumentException("缺少定时检索 ID");
        ScheduledSearch e = mapper.selectById(id);
        if (e == null) throw new IllegalArgumentException("定时检索不存在");
        DataScopeHelper.Scope scope = SearchScope.current();
        if (!SearchScope.canAccess(scope, e.getOwner(), e.getNodeCode())) {
            throw new AccessDeniedException("无权访问该定时检索");
        }
        return e;
    }

    public static LocalDateTime nextRun(String cron, LocalDateTime from) {
        if (cron == null || cron.isBlank()) throw new IllegalArgumentException("cron 表达式不能为空");
        try {
            LocalDateTime next = CronExpression.parse(cron).next(from);
            if (next == null) throw new IllegalArgumentException("cron 无未来执行时间");
            return next;
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("cron 表达式非法: " + e.getMessage());
        }
    }
}
