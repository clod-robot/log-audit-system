package com.audit.collector.netflow;

import com.audit.collector.core.IngestPipeline;
import com.audit.collector.core.ReceiverPortResolver;
import com.audit.collector.model.CollectProtocol;
import com.audit.concurrent.MetricsCollector;
import com.audit.utils.IpUtils;
import io.netty.bootstrap.Bootstrap;
import io.netty.channel.Channel;
import io.netty.channel.ChannelFuture;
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
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * NetFlow v5/v9 / IPFIX UDP 接收器（默认 2055/udp）。
 *
 * <p>PERF-04：Netty IO 线程只做报文校验与必要字节拷贝，解码 + 入湖发布提交到有界业务线程池，
 * 队列满时计数并丢弃（限频告警），绝不阻塞收包线程。</p>
 * <p>REL-04：启动时同步等待 bind 结果，绑定失败直接抛异常使应用启动失败；
 * 通道 inactive 时更新监听健康状态，供健康检查读取。</p>
 */
@Slf4j
@Component
public class NettyNetflowServer {

    private static final int WORKER_QUEUE_CAPACITY = 2000;
    private static final int MAX_WORKERS = 4;

    @Value("${audit.netflow.enabled:false}")
    private boolean enabled;
    @Value("${audit.netflow.udp-port:2055}")
    private int udpPort = 2055;
    @Value("${audit.netflow.bind-address:0.0.0.0}")
    private String bindAddress = "0.0.0.0";
    @Value("${audit.netflow.allowed-sources:}")
    private String allowedSources = "";
    @Value("${audit.netflow.max-packet-bytes:65535}")
    private int maxPacketBytes = 65535;
    @Value("${audit.netflow.max-records-per-datagram:1000}")
    private int maxRecords = 1000;

    private final IngestPipeline pipeline;
    private final MetricsCollector metrics;
    private final ReceiverPortResolver portResolver;

    private final NetflowTemplateRegistry templates = new NetflowTemplateRegistry();
    private volatile NetflowDecoder decoder;
    private final ThreadPoolExecutor workers;
    private final AtomicLong rejectedCount = new AtomicLong();
    private EventLoopGroup group;
    private volatile Channel channel;
    /** 监听健康状态：bind 成功为 true，通道 inactive / 绑定失败 / 停止为 false */
    volatile boolean healthy;

    @Autowired
    public NettyNetflowServer(IngestPipeline pipeline, MetricsCollector metrics, ReceiverPortResolver portResolver) {
        this(pipeline, metrics, portResolver, defaultWorkers(), WORKER_QUEUE_CAPACITY);
    }

    /** 测试入口：可自定义业务线程数与有界队列容量 */
    NettyNetflowServer(IngestPipeline pipeline, MetricsCollector metrics, ReceiverPortResolver portResolver,
                       int workerCount, int queueCapacity) {
        this.pipeline = pipeline;
        this.metrics = metrics;
        this.portResolver = portResolver;
        this.decoder = new NetflowDecoder(templates, metrics, NetflowDecoder.MAX_RECORDS_PER_DATAGRAM);
        int threads = Math.max(1, workerCount);
        int capacity = Math.max(1, queueCapacity);
        AtomicInteger idx = new AtomicInteger();
        this.workers = new ThreadPoolExecutor(threads, threads, 60L, TimeUnit.SECONDS,
                new ArrayBlockingQueue<>(capacity),
                r -> {
                    Thread t = new Thread(r, "netflow-worker-" + idx.incrementAndGet());
                    t.setDaemon(true);
                    return t;
                },
                new ThreadPoolExecutor.AbortPolicy());
    }

    private static int defaultWorkers() {
        return Math.max(1, Math.min(MAX_WORKERS, Runtime.getRuntime().availableProcessors()));
    }

    @PostConstruct
    public void start() {
        if (!enabled) {
            log.info("NetFlow/IPFIX 接收器已禁用（audit.netflow.enabled=false）");
            return;
        }
        decoder = new NetflowDecoder(templates, metrics, normalizeMaxRecords());
        // REL-04：同步绑定，失败直接抛出异常中断应用启动，避免静默 ready
        doStart();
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
        EventLoopGroup newGroup = new NioEventLoopGroup(2);
        try {
            Bootstrap bootstrap = new Bootstrap();
            bootstrap.group(newGroup)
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
            ChannelFuture future = bootstrap.bind(target).sync();
            group = newGroup;
            channel = future.channel();
            healthy = true;
            log.info("NetFlow/IPFIX 接收器启动成功，监听 {}:{}（可信源 {} 条）", addr, port, allowed.size());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            healthy = false;
            newGroup.shutdownGracefully();
            log.error("NetFlow/IPFIX 接收器绑定 {}:{} 被中断", addr, port);
            throw new IllegalStateException("NetFlow/IPFIX 接收器绑定 " + addr + ":" + port + " 被中断", e);
        } catch (Exception e) {
            healthy = false;
            newGroup.shutdownGracefully();
            log.error("NetFlow/IPFIX 接收器绑定 {}:{} 失败: {}", addr, port, e.getMessage());
            throw new IllegalStateException("NetFlow/IPFIX 接收器绑定 " + addr + ":" + port + " 失败: " + e.getMessage(), e);
        }
    }

    @PreDestroy
    public void stop() {
        healthy = false;
        Channel ch = channel;
        if (ch != null) {
            try {
                ch.close().syncUninterruptibly();
            } catch (Exception e) {
                log.debug("关闭 NetFlow 通道异常: {}", e.getMessage());
            }
        }
        EventLoopGroup g = group;
        if (g != null) {
            g.shutdownGracefully();
        }
        workers.shutdown();
        try {
            if (!workers.awaitTermination(2, TimeUnit.SECONDS)) {
                workers.shutdownNow();
            }
        } catch (InterruptedException e) {
            workers.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }

    /** 因业务线程池过载被拒绝/丢弃的报文计数 */
    public long getRejectedCount() {
        return rejectedCount.get();
    }

    /** 监听通道健康状态：绑定成功且通道未 inactive 时为 true */
    public boolean isHealthy() {
        return healthy;
    }

    final class Handler extends SimpleChannelInboundHandler<DatagramPacket> {

        private final List<String> allowed;

        Handler(List<String> allowed) {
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
            // 只在 Netty IO 线程完成 ByteBuf -> byte[] 的必要拷贝；SimpleChannelInboundHandler
            // 在 channelRead0 返回后自动释放报文引用，业务任务只持有不可变副本，避免跨线程访问 ByteBuf。
            byte[] bytes = new byte[size];
            packet.content().getBytes(packet.content().readerIndex(), bytes);
            final String exporter = ip;
            final NetflowDecoder dec = decoder;
            try {
                workers.execute(() -> {
                    try {
                        for (var event : dec.decode(bytes, exporter)) {
                            pipeline.ingest(event, null);
                        }
                    } catch (Exception e) {
                        if (metrics != null) metrics.increment("netflow.dropped");
                        log.debug("NetFlow 报文解析失败 from={}: {}", exporter, e.getMessage());
                    }
                });
            } catch (RejectedExecutionException e) {
                long n = rejectedCount.incrementAndGet();
                if (metrics != null) metrics.increment("netflow.worker_rejected");
                if ((n & 1023L) == 1L) {
                    log.warn("NetFlow 业务线程池已满，丢弃报文（累计 {} 条），from={}", n, exporter);
                }
            }
        }

        @Override
        public void channelInactive(ChannelHandlerContext ctx) throws Exception {
            healthy = false;
            if (metrics != null) metrics.increment("netflow.channel_inactive");
            log.warn("NetFlow/IPFIX 监听通道已失效（inactive），健康状态置为 false");
            super.channelInactive(ctx);
        }
    }
}
