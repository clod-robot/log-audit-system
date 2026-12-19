package com.audit.search;

import com.audit.entity.AuditLog;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * 版本A（mysql）的二级索引写入器：空实现。
 *
 * <p>不带全文检索的版本无需 ES，所有写入在此直接丢弃，零网络/零序列化开销。
 * 这是"不带全文检索版"能精简掉 ES/Logstash 的关键——落库链路无需任何改动。</p>
 */
@Component
@ConditionalOnProperty(name = "audit.search.engine", havingValue = "mysql", matchIfMissing = true)
public class NoopLogIndexWriter implements LogIndexWriter {

    @Override
    public String engineName() {
        return "mysql";
    }

    @Override
    public void writeBatch(List<AuditLog> logs) {
        // 无操作：版本A不需要二级索引
    }
}
