package com.audit.collector.netflow;

import com.audit.collector.core.IngestPipeline;
import com.audit.collector.core.ReceiverPortResolver;
import com.audit.collector.model.CollectProtocol;
import com.audit.concurrent.MetricsCollector;
import com.audit.utils.IpUtils;
import io.netty.bootstrap.Bootstrap;
import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelInitializer;
import io.netty.channel.ChannelOption;
import io.netty.channel.EventLoopGroup;
import io.netty.channel.SimpleChannelInboundHandler;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.DatagramPacket;
import io.netty.channel.socket.nio.NioDatagramChannel;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

/**
 * NetFlow v5/v9 / IPFIX UDP 接收器（默认 2055/udp）。
 *
 * <p>接收线程只做有界解码 + 入湖管道发布；报文限长、记录数限条、可信源白名单、
 * 异常计数全部在解码前完成，异常报文丢弃不影响采集主链路。</p>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class NettyNetflowServer {

    @Value("${audit.netflow.enabled:false}")
    private boolean enabled;
    @Value("${audit.netflow.udp-port:2055}")
    private int udpPort;
    @Value("${audit.netflow.bind-address:0.0.0.0}")
    private String bindAddress;
    @Value("${audit.netflow.allowed-sources:}")
    private String allowedSources;
    @Value("${audit.netflow.max-packet-bytes:65535}")
    private int maxPacketBytes;
    @Value("${audit.netflow.max-records-per-datagram:1000}")
    private int maxRecords;

    private final IngestPipeline pipeline;
    private final MetricsCollector metrics;
    private final ReceiverPortResolver portResolver;

    private final NetflowTemplateRegistry templates = new NetflowTemplateRegistry();
    private volatile NetflowDecoder decoder;
    private EventLoopGroup group;
    private volatile Channel channel;

    @PostConstruct
    public void start() {
        if (!enabled) {
            log.info("NetFlow/IPFIX 接收器已禁用（audit.netflow.enabled=false）");
            return;
        }
        decoder = new NetflowDecoder(templates, metrics, normalizeMaxRecords());
        Thread t = new Thread(this::doStart, "netflow-udp-bootstrap");
        t.setDaemon(true);
        t.start();
    }

    private int normalizeMaxRecords() {
        return maxRecords > 0 ? Math.min(maxRecords, NetflowDecoder.MAX_RECORDS_PER_DATAGRAM) : NetflowDecoder.MAX_RECORDS_PER_DATAGRAM;
    }

    private void doStart() {
        int port = portResolver.resolvePort(CollectProtocol.NETFLOW_UDP, udpPort, "audit.netflow.udp-port");
        String addr = portResolver.resolveBindAddress(bindAddress);
        String sources = allowedSources == null ? "" : allowedSources;
        List<String> allowed = Arrays.stream(sources.split(","))
                .map(String::trim).filter(s -> !s.isEmpty() && !"0.0.0.0/0".equals(s)).toList();
        group = new NioEventLoopGroup(2);
        try {
            Bootstrap bootstrap = new Bootstrap();
            bootstrap.group(group)
                    .channel(NioDatagramChannel.class)
                    .option(ChannelOption.SO_BROADCAST, false)
                    .option(ChannelOption.SO_RCVBUF, 1024 * 1024)
                    .handler(new ChannelInitializer<NioDatagramChannel>() {
                        @Override
                        protected void initChannel(NioDatagramChannel ch) {
                            ch.pipeline().addLast(new Handler(allowed));
                        }
                    });
            InetSocketAddress target = "0.0.0.0".equals(addr)
                    ? new InetSocketAddress(port) : new InetSocketAddress(InetAddress.getByName(addr), port);
            channel = bootstrap.bind(target).sync().channel();
            log.info("NetFlow/IPFIX 接收器启动成功，监听 {}:{}（可信源 {} 条）", addr, port, allowed.size());
        } catch (Exception e) {
            log.error("NetFlow/IPFIX 接收器绑定 {}:{} 失败: {}", addr, port, e.getMessage());
        }
    }

    @PreDestroy
    public void stop() {
        if (channel != null) channel.close();
        if (group != null) group.shutdownGracefully();
    }

    private final class Handler extends SimpleChannelInboundHandler<DatagramPacket> {

        private final List<String> allowed;

        private Handler(List<String> allowed) {
            this.allowed = allowed;
        }

        @Override
        protected void channelRead0(ChannelHandlerContext ctx, DatagramPacket packet) {
            if (metrics != null) metrics.increment("netflow.packets_received");
            String ip = packet.sender().getAddress().getHostAddress();
            if (!allowed.isEmpty() && !IpUtils.inAny(allowed, ip)) {
                if (metrics != null) metrics.increment("netflow.dropped");
                return;
            }
            int size = packet.content().readableBytes();
            if (size <= 0 || size > maxPacketBytes) {
                if (metrics != null) metrics.increment("netflow.dropped");
                return;
            }
            byte[] bytes = new byte[size];
            packet.content().getBytes(packet.content().readerIndex(), bytes);
            try {
                for (var event : decoder.decode(bytes, ip)) {
                    pipeline.ingest(event, null);
                }
            } catch (Exception e) {
                if (metrics != null) metrics.increment("netflow.dropped");
                log.debug("NetFlow 报文解析失败 from={}: {}", ip, e.getMessage());
            }
        }
    }
}
