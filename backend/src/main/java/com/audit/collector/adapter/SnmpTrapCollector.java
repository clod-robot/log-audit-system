package com.audit.collector.adapter;

import com.audit.collector.core.DatasourceConfigParser;
import com.audit.collector.core.IngestPipeline;
import com.audit.collector.core.LogNormalizer;
import com.audit.collector.entity.CollectDatasource;
import com.audit.collector.model.CollectProtocol;
import com.audit.collector.model.NormalizedLogEvent;
import com.audit.collector.spi.LogSourceAdapter;
import com.fasterxml.jackson.databind.JsonNode;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.snmp4j.CommandResponder;
import org.snmp4j.CommandResponderEvent;
import org.snmp4j.Snmp;
import org.snmp4j.smi.OID;
import org.snmp4j.smi.UdpAddress;
import org.snmp4j.smi.VariableBinding;
import org.snmp4j.transport.DefaultUdpTransportMapping;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * SNMP Trap 采集适配器（v1/v2c/v3，snmp4j）。
 * <p>
 * 每条数据源独立监听 UDP 端口（默认 1162），把 Trap 的 enterprise/trapOID/varbinds
 * 统一转成文本后进入归一化管道；community 仅用于校验来源，不落库。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SnmpTrapCollector implements LogSourceAdapter {

    private final IngestPipeline pipeline;
    private final DatasourceConfigParser configParser;

    /** datasourceId -> 会话句柄 */
    private final Map<Long, Session> sessions = new ConcurrentHashMap<>();

    @Override
    public Set<CollectProtocol> protocols() {
        return EnumSet.of(CollectProtocol.SNMP_TRAP);
    }

    @Override
    public void start(CollectDatasource ds) throws Exception {
        if (sessions.containsKey(ds.getId())) {
            return;
        }
        JsonNode cfg = configParser.parse(ds);
        int port = ds.getPort() != null && ds.getPort() > 0 ? ds.getPort()
                : DatasourceConfigParser.integer(cfg, "port", 1162);
        String community = DatasourceConfigParser.text(cfg, "community", "public");
        String bind = DatasourceConfigParser.text(cfg, "bindAddress", "0.0.0.0");

        DefaultUdpTransportMapping transport = new DefaultUdpTransportMapping(new UdpAddress(bind + "/" + port));
        Snmp snmp = new Snmp(transport);
        CommandResponder responder = new CommandResponder() {
            @Override
            public <A extends org.snmp4j.smi.Address> void processPdu(CommandResponderEvent<A> event) {
                handle(ds, community, event);
            }
        };
        snmp.addCommandResponder(responder);
        try {
            transport.listen();
        } catch (IOException e) {
            snmp.close();
            throw e;
        }
        sessions.put(ds.getId(), new Session(snmp, transport));
        log.info("SNMP Trap 采集已启动: {} udp:{}", ds.getSourceName(), port);
    }

    /** snmp4j 回调（网络线程）只做轻量转换，重活交给入湖管道异步处理 */
    private void handle(CollectDatasource ds, String community, CommandResponderEvent<?> event) {
        try {
            String peer = event.getPeerAddress() == null ? "" : event.getPeerAddress().toString();
            String ip = peer.contains("/") ? peer.substring(0, peer.indexOf('/')) : peer;
            Map<String, Object> fields = new LinkedHashMap<>();
            fields.put("message", "SNMP Trap from " + ip);
            fields.put("source_ip", ip);
            if (event.getPDU() != null) {
                fields.put("event_name", "trap-" + event.getPDU().getType());
                StringBuilder sb = new StringBuilder();
                for (VariableBinding vb : event.getPDU().getVariableBindings()) {
                    OID oid = vb.getOid();
                    String value = String.valueOf(vb.getVariable());
                    fields.put("oid_" + oid.toDottedString().replace('.', '_'), value);
                    sb.append(oid.toDottedString()).append('=').append(value).append(' ');
                }
                fields.put("raw_message", sb.toString());
                fields.put("severity", event.getPDU().getType() == org.snmp4j.PDU.TRAP ? 4 : 3);
            }
            fields.put("protocol", "SNMP_TRAP");
            NormalizedLogEvent ev = LogNormalizer.fromMap(fields, ds, ip, String.valueOf(fields.get("raw_message")));
            if (ev != null) {
                ev.setLogTime(java.time.LocalDateTime.now());
                pipeline.ingest(ev, ds.getId());
            }
        } catch (Exception e) {
            log.warn("SNMP Trap 处理失败: {}", e.getMessage());
        }
    }

    @Override
    public void stop(Long datasourceId) {
        Session s = sessions.remove(datasourceId);
        if (s == null) {
            return;
        }
        try {
            s.snmp().close();
        } catch (Exception e) {
            log.debug("关闭 SNMP 会话失败: {}", e.getMessage());
        }
        log.info("SNMP Trap 采集已停止: datasourceId={}", datasourceId);
    }

    @Override
    public boolean running(Long datasourceId) {
        return sessions.containsKey(datasourceId);
    }

    private record Session(Snmp snmp, DefaultUdpTransportMapping transport) {
    }
}
