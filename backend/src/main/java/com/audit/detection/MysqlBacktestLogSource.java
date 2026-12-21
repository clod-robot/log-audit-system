package com.audit.detection;

import com.audit.entity.AuditLog;
import com.audit.mapper.AuditLogMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.List;
import java.util.function.Consumer;

/**
 * 版本A（MySQL）回测日志源：按 (log_time, id) 键集分页扫描，避免深分页 OFFSET 退化。
 */
@Component
@ConditionalOnProperty(name = "audit.search.engine", havingValue = "mysql", matchIfMissing = true)
@RequiredArgsConstructor
public class MysqlBacktestLogSource implements BacktestLogSource {

    private final AuditLogMapper auditLogMapper;

    @Override
    public String engineName() {
        return "mysql";
    }

    @Override
    public long scan(LocalDateTime start, LocalDateTime end, int maxScan, int batchSize,
                     Consumer<List<AuditLog>> consumer) {
        long scanned = 0;
        LocalDateTime afterTime = null;
        Long afterId = null;
        while (scanned < maxScan) {
            int limit = (int) Math.min(batchSize, maxScan - scanned);
            List<AuditLog> rows = auditLogMapper.scanTimeRange(start, end, afterTime, afterId, limit);
            if (rows == null || rows.isEmpty()) break;
            consumer.accept(rows);
            scanned += rows.size();
            AuditLog last = rows.get(rows.size() - 1);
            afterTime = last.getLogTime();
            afterId = last.getId();
            if (rows.size() < limit) break;
        }
        return scanned;
    }
}
