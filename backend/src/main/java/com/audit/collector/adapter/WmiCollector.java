package com.audit.collector.adapter;

import com.audit.collector.core.CollectStatsService;
import com.audit.collector.core.DatasourceConfigParser;
import com.audit.collector.core.IngestPipeline;
import com.audit.collector.core.LogNormalizer;
import com.audit.collector.entity.CollectDatasource;
import com.audit.collector.model.CollectProtocol;
import com.audit.collector.model.NormalizedLogEvent;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.EnumSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/**
 * WMI 采集适配器（Windows 主机事件日志 / 性能计数）。
 * <p>
 * Java 无法直接调用 WMI COM，这里通过 PowerShell 的 Get-CimInstance 获取并转 JSON；
 * 仅支持本机 WMI（远程请通过 WinRM 在 Agent 侧采集后上报），类名与过滤条件做白名单校验，
 * 避免配置注入到命令行。
 */
@Slf4j
@Component
public class WmiCollector extends AbstractPollingAdapter {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Pattern SAFE_CLASS = Pattern.compile("^[A-Za-z0-9_]{1,64}$");
    private static final DateTimeFormatter DMTF = DateTimeFormatter.ofPattern("yyyyMMddHHmmss");
    private static final boolean WINDOWS = System.getProperty("os.name", "").toLowerCase().contains("win");

    public WmiCollector(IngestPipeline pipeline, CollectStatsService statsService,
                        DatasourceConfigParser configParser) {
        super(pipeline, statsService, configParser);
    }

    @Override
    public Set<CollectProtocol> protocols() {
        return EnumSet.of(CollectProtocol.WMI);
    }

    @Override
    protected String protocolName() {
        return "WMI";
    }

    @Override
    protected int defaultIntervalSec() {
        return 120;
    }

    @Override
    protected void poll(CollectDatasource ds, JsonNode cfg) throws Exception {
        if (!WINDOWS) {
            throw new IllegalStateException("WMI 仅支持 Windows 采集节点；Linux 主机请使用 Agent/Syslog");
        }
        String className = DatasourceConfigParser.text(cfg, "className", "Win32_NTLogEvent");
        if (!SAFE_CLASS.matcher(className).matches()) {
            throw new IllegalArgumentException("WMI 类名非法");
        }
        int maxRecords = Math.max(1, Math.min(DatasourceConfigParser.integer(cfg, "maxRecords", 200), 2000));
        String filter = buildFilter(cfg);
        String script = buildScript(className, filter, maxRecords);

        ProcessBuilder pb = new ProcessBuilder("powershell", "-NoProfile", "-NonInteractive",
                "-ExecutionPolicy", "Bypass", "-Command", script);
        pb.redirectErrorStream(true);
        Process process = pb.start();
        StringBuilder out = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (out.length() < 8 * 1024 * 1024) {
                    out.append(line).append('\n');
                }
            }
        }
        if (!process.waitFor(60, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new IllegalStateException("WMI 查询超时");
        }
        if (process.exitValue() != 0) {
            throw new IllegalStateException("WMI 查询失败: " + abbreviate(out.toString(), 300));
        }
        String text = out.toString().trim();
        if (text.isEmpty() || "null".equals(text)) {
            return;
        }
        JsonNode root = JSON.readTree(text);
        if (root.isArray()) {
            for (JsonNode item : root) {
                ingest(ds, item);
            }
        } else if (root.isObject()) {
            ingest(ds, root);
        }
    }

    private void ingest(CollectDatasource ds, JsonNode item) {
        Map<String, Object> row = new LinkedHashMap<>();
        Iterator<Map.Entry<String, JsonNode>> fields = item.fields();
        while (fields.hasNext() && row.size() < 64) {
            Map.Entry<String, JsonNode> e = fields.next();
            row.put(e.getKey(), e.getValue().isValueNode() ? e.getValue().asText() : e.getValue().toString());
        }
        String raw = row.toString();
        NormalizedLogEvent ev = LogNormalizer.fromMap(row, ds, null, raw);
        if (ev != null) {
            pipeline.ingest(ev, ds.getId());
        }
    }

    /** 过滤条件：用户 filter + 时间窗口（TimeGenerated > now-N 分钟），单引号转义防止注入 */
    private String buildFilter(JsonNode cfg) {
        String userFilter = DatasourceConfigParser.text(cfg, "filter", null);
        StringBuilder f = new StringBuilder();
        if (userFilter != null && !userFilter.isBlank()) {
            if (userFilter.length() > 512) {
                userFilter = userFilter.substring(0, 512);
            }
            f.append(userFilter);
        }
        int sinceMinutes = DatasourceConfigParser.integer(cfg, "sinceMinutes", 5);
        String timeColumn = DatasourceConfigParser.text(cfg, "timeColumn", "TimeGenerated");
        if (sinceMinutes > 0 && timeColumn != null && SAFE_CLASS.matcher(timeColumn).matches()) {
            LocalDateTime since = LocalDateTime.now().minusMinutes(sinceMinutes);
            OffsetDateTime odt = since.atZone(ZoneId.systemDefault()).toOffsetDateTime();
            String dmtf = odt.format(DMTF) + ".000000" + formatOffset(odt.getOffset().getTotalSeconds());
            if (f.length() > 0) {
                f.append(" AND ");
            }
            f.append(timeColumn).append(" > '").append(dmtf).append('\'');
        }
        return f.toString();
    }

    private String buildScript(String className, String filter, int maxRecords) {
        String escaped = filter == null ? "" : filter.replace("'", "''");
        StringBuilder sb = new StringBuilder();
        sb.append("$ErrorActionPreference='Stop';");
        sb.append("$r=Get-CimInstance -ClassName '").append(className).append('\'');
        if (!escaped.isBlank()) {
            sb.append(" -Filter '").append(escaped).append('\'');
        }
        sb.append(" -ErrorAction Stop | Select-Object -First ").append(maxRecords)
                .append(" | ConvertTo-Json -Depth 3 -Compress;");
        sb.append("if($null -eq $r){'[]'}else{$r}");
        return sb.toString();
    }

    private static String formatOffset(int totalSeconds) {
        int minutes = Math.abs(totalSeconds) / 60;
        return (totalSeconds >= 0 ? "+" : "-") + String.format("%03d", minutes);
    }

    private static String abbreviate(String s, int max) {
        if (s == null) {
            return "";
        }
        String t = s.replace('\n', ' ').trim();
        return t.length() > max ? t.substring(0, max) : t;
    }
}
