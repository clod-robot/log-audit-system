package com.audit.collector.adapter;

import com.audit.collector.cloud.CloudAccountService;
import com.audit.collector.cloud.CloudClientFactory;
import com.audit.collector.cloud.CloudProviderClient;
import com.audit.collector.core.CollectStatsService;
import com.audit.collector.core.DatasourceConfigParser;
import com.audit.collector.core.IngestPipeline;
import com.audit.collector.core.LogNormalizer;
import com.audit.collector.entity.CollectDatasource;
import com.audit.collector.entity.CloudAccount;
import com.audit.collector.model.CollectProtocol;
import com.audit.collector.model.NormalizedLogEvent;
import com.fasterxml.jackson.databind.JsonNode;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 云产品日志采集：按增量游标调用 SLS/CLS/LTS 拉取云审计日志（跨账号、跨区域数据源由发现服务自动创建）。
 */
@Slf4j
@Component
public class CloudLogCollector extends AbstractPollingAdapter {

    private final CloudAccountService accountService;
    private final CloudClientFactory clientFactory;

    /** datasourceId -> 上次拉取到的毫秒时间戳 */
    private final Map<Long, Long> cursors = new ConcurrentHashMap<>();

    public CloudLogCollector(IngestPipeline pipeline, CollectStatsService statsService,
                             DatasourceConfigParser configParser, CloudAccountService accountService,
                             CloudClientFactory clientFactory) {
        super(pipeline, statsService, configParser);
        this.accountService = accountService;
        this.clientFactory = clientFactory;
    }

    @Override
    public Set<CollectProtocol> protocols() {
        return EnumSet.of(CollectProtocol.CLOUD_LOG);
    }

    @Override
    protected String protocolName() {
        return "CLOUD_LOG";
    }

    @Override
    protected int defaultIntervalSec() {
        return 60;
    }

    @Override
    protected void poll(CollectDatasource ds, JsonNode cfg) {
        if (ds.getCloudAccountId() == null) {
            throw new IllegalStateException("云产品数据源未绑定云账号");
        }
        CloudAccount account = accountService.loadForUse(ds.getCloudAccountId());
        CloudProviderClient client = clientFactory.require(account.getProvider());
        CloudProviderClient.CloudAuth auth = client.resolveAuth(account);

        long now = System.currentTimeMillis();
        int lookbackMin = Math.max(1, DatasourceConfigParser.integer(cfg, "lookbackMinutes", 5));
        long from = cursors.getOrDefault(ds.getId(), now - lookbackMin * 60_000L) + 1;
        int limit = Math.max(1, Math.min(DatasourceConfigParser.integer(cfg, "limit", 100), 1000));

        List<Map<String, Object>> logs = client.pullLogs(auth, cfg, from, now, limit);
        int count = 0;
        for (Map<String, Object> row : logs) {
            NormalizedLogEvent ev = LogNormalizer.fromMap(row, ds, null, String.valueOf(row));
            if (ev != null) {
                pipeline.ingest(ev, ds.getId());
                count++;
            }
        }
        cursors.put(ds.getId(), now);
        if (count > 0) {
            log.debug("云日志采集[{}] 本次 {} 条", ds.getSourceName(), count);
        }
    }
}
