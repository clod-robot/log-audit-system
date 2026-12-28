package com.audit.netty;

import com.audit.collector.core.ReceiverPortResolver;
import com.audit.collector.model.CollectProtocol;
import com.audit.utils.IpUtils;
import io.netty.bootstrap.Bootstrap;
import io.netty.channel.*;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.DatagramPacket;
import io.netty.channel.socket.nio.NioDatagramChannel;
import io.netty.channel.SimpleChannelInboundHandler;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.StandardProtocolFamily;
import java.net.StandardSocketOptions;
import java.nio.channels.DatagramChannel;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Netty Syslog UDP 服务器（高性能，单端口接收多源日志）
 * <p>
 * 监听端口优先取 sys_config（接入协议页修改即时生效），无配置时回落 yml；
 * 支持运行期动态重绑（rebind），改端口无需重启后端。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class NettySyslogServer {

    @Value("${netty.syslog.enabled:true}")
    private boolean enabled;

    @Value("${netty.syslog.udp-port:5140}")
    private int udpPort;

    @Value("${netty.syslog.worker-threads:4}")
    private int workerThreads;

    @Value("${netty.syslog.bind-address:0.0.0.0}")
    private String bindAddress;

    /**
     * 可信源白名单：精确 IP 或 CIDR（如 10.0.0.0/8）。
     * 原实现按字符串前缀匹配，"10.0.1" 会误放行 10.0.10.5，等同于白名单绕过。
     */
    @Value("${netty.syslog.allowed-sources:}")
    private String allowedSources;

    /** UDP 接收缓冲字节数（Linux 实际值会自动翻倍并受 net.core.rmem_max 限制） */
    @Value("${netty.syslog.recv-buffer-bytes:2097152}")
    private int recvBufferBytes = 2 * 1024 * 1024;

    /** SO_REUSEPORT 多通道 UDP 接收数；>1 时每个 socket 绑定独立 EventLoop，不支持则回落 1 */
    @Value("${netty.syslog.udp-receive-channels:1}")
    private int udpReceiveChannels = 1;

    private final SyslogChannelHandler syslogChannelHandler;
    private final ReceiverPortResolver receiverPortResolver;

    private List<String> allowedRanges = List.of();
    private EventLoopGroup group;
    private volatile List<Channel> channels = List.of();
    private volatile int activePort = -1;
    private volatile String activeBindAddress = "0.0.0.0";
    /** 当前生效的可信源白名单（规范化串），用于判断配置是否真的发生变化 */
    private volatile String activeSourcesKey = "";

    @PostConstruct
    public void start() {
        if (!enabled) {
            log.info("Syslog 接收器已禁用");
            return;
        }
        Thread bootstrap = new Thread(this::doStart, "netty-syslog-bootstrap");
        bootstrap.setDaemon(true);
        bootstrap.start();
    }

    private void doStart() {
        int port = receiverPortResolver.resolvePort(CollectProtocol.SYSLOG_UDP, udpPort, "netty.syslog.udp-port");
        String addr = receiverPortResolver.resolveBindAddress(bindAddress);
        group = new NioEventLoopGroup(workerThreads);
        if (!bindTo(port, addr)) {
            // 配置端口绑定失败（如特权端口/被占用）时回落 yml 端口
            if (port != udpPort) {
                log.warn("Syslog UDP 绑定端口 {} 失败，回落默认端口 {}", port, udpPort);
                bindTo(udpPort, addr);
            }
        }
    }

    /** 解析可信源白名单（sys_config 覆盖优先，回落 env/yml） */
    private void refreshAllowedRanges() {
        String sources = receiverPortResolver.resolveAllowedSources(allowedSources);
        if (sources != null && !sources.isBlank()) {
            allowedRanges = Arrays.stream(sources.split(","))
                    .map(String::trim).filter(s -> !s.isEmpty()).collect(Collectors.toList());
            log.info("Syslog 可信源白名单已启用: {}", allowedRanges);
        } else {
            allowedRanges = List.of();
            log.info("Syslog 可信源白名单未启用（不限制来源）");
        }
        activeSourcesKey = normalizeSources(sources);
    }

    /** 白名单规范化：去空白后比较，避免仅格式差异触发无谓的通道重建 */
    private String sourcesKey() {
        return normalizeSources(receiverPortResolver.resolveAllowedSources(allowedSources));
    }

    private static String normalizeSources(String sources) {
        return sources == null ? "" : sources.replace(" ", "").replace("\t", "");
    }

    /** 绑定监听端口；成功返回 true 并更新 activePort。每次绑定时同步刷新白名单 */
    private synchronized boolean bindTo(int port, String bindAddr) {
        refreshAllowedRanges();
        final List<String> effectiveRanges = allowedRanges;
        final InetSocketAddress bindAddr2;
        try {
            bindAddr2 = "0.0.0.0".equals(bindAddr)
                    ? new InetSocketAddress(port)
                    : new InetSocketAddress(InetAddress.getByName(bindAddr), port);
        } catch (Exception e) {
            log.error("Syslog UDP 绑定地址解析失败 {}: {}", bindAddr, e.getMessage());
            return false;
        }
        int desired = Math.max(1, Math.min(udpReceiveChannels, Math.max(1, workerThreads)));
        if (desired > 1) {
            List<Channel> multi = bindChannels(port, bindAddr, bindAddr2, desired, true, effectiveRanges);
            if (multi != null) {
                channels = multi;
                activePort = port;
                activeBindAddress = bindAddr;
                log.info("Syslog UDP 接收器启动成功（SO_REUSEPORT {} 通道），监听 {}:{}, SO_RCVBUF={}",
                        multi.size(), bindAddr, port, recvBufferBytes);
                return true;
            }
            log.warn("SO_REUSEPORT 多通道 UDP 绑定不可用，回落单通道监听 {}:{}", bindAddr, port);
        }
        List<Channel> single = bindChannels(port, bindAddr, bindAddr2, 1, false, effectiveRanges);
        if (single == null) {
            log.error("Syslog UDP 接收器绑定端口 {} 失败", port);
            return false;
        }
        channels = single;
        activePort = port;
        activeBindAddress = bindAddr;
        log.info("Syslog UDP 接收器启动成功，监听 {}:{}, SO_RCVBUF={}", bindAddr, port, recvBufferBytes);
        return true;
    }

    /**
     * 绑定 count 个 UDP 通道；reusePort=true 时在各通道 bind 前设置 SO_REUSEPORT，
     * 每个通道由独立 EventLoop 承载，实现多核并行收包。任一失败则关闭已建通道并返回 null。
     */
    private List<Channel> bindChannels(int port, String bindAddr, InetSocketAddress bindAddr2,
                                       int count, boolean reusePort, List<String> effectiveRanges) {
        List<Channel> created = new ArrayList<>(count);
        List<DatagramChannel> openedSockets = new ArrayList<>(count);
        try {
            for (int i = 0; i < count; i++) {
                // 在 bind 前通过 JDK NIO 打开 socket 并设置 SO_REUSEPORT，再交给 Netty 包装
                StandardProtocolFamily family = bindAddr2.getAddress() instanceof Inet6Address
                        ? StandardProtocolFamily.INET6 : StandardProtocolFamily.INET;
                DatagramChannel javaChannel = DatagramChannel.open(family);
                if (reusePort) {
                    javaChannel.setOption(StandardSocketOptions.SO_REUSEPORT, true);
                }
                javaChannel.configureBlocking(false);
                openedSockets.add(javaChannel);
                Bootstrap bootstrap = new Bootstrap();
                bootstrap.group(group.next())
                        .channelFactory(() -> new NioDatagramChannel(javaChannel))
                        .option(ChannelOption.SO_BROADCAST, false)   // 安全修复：不接收广播包
                        .option(ChannelOption.SO_RCVBUF, recvBufferBytes)
                        .handler(new ChannelInitializer<NioDatagramChannel>() {
                            @Override
                            protected void initChannel(NioDatagramChannel ch) {
                                ChannelPipeline p = ch.pipeline();
                                // 安全修复：源 IP 白名单过滤器（放在解码器之前）
                                if (!effectiveRanges.isEmpty()) {
                                    p.addLast(new SimpleChannelInboundHandler<DatagramPacket>(false) {
                                        @Override
                                        protected void channelRead0(ChannelHandlerContext ctx, DatagramPacket packet) {
                                            String ip = IpUtils.normalize(packet.sender().getAddress().getHostAddress());
                                            if (IpUtils.inAny(effectiveRanges, ip)) {
                                                ctx.fireChannelRead(packet); // autoRelease=false，由下游 SyslogDecoder 负责释放
                                            } else {
                                                log.debug("拒绝非可信源的 syslog 报文: {}", ip);
                                                packet.release();
                                            }
                                        }
                                    });
                                }
                                p.addLast(new SyslogDecoder());
                                p.addLast(syslogChannelHandler);
                            }
                        });
                created.add(bootstrap.bind(bindAddr2).sync().channel());
            }
            return created;
        } catch (Exception e) {
            log.warn("Syslog UDP 绑定 port={} count={} reusePort={} 失败: {}", port, count, reusePort, e.getMessage());
            for (Channel ch : created) {
                try { ch.close().syncUninterruptibly(); } catch (Exception ignored) { }
            }
            for (DatagramChannel dc : openedSockets) {
                try { dc.close(); } catch (Exception ignored) { }
            }
            return null;
        }
    }

    /**
     * 运行期动态重绑监听端口（接入协议页/设置中心改端口、绑定地址、白名单后调用，免重启）。
     * 重绑时同时从 sys_config 重新解析绑定地址与可信源白名单。
     *
     * @return true=重绑成功（或端口未变化）
     */
    public synchronized boolean rebind(int newPort) {
        if (!enabled || newPort < 1 || newPort > 65535) {
            return false;
        }
        if (group == null) {
            return false;
        }
        String resolvedAddr = receiverPortResolver.resolveBindAddress(bindAddress);
        // 端口、绑定地址、可信源都未变化：直接返回，避免关闭/重建监听通道造成瞬时丢包
        if (newPort == activePort && resolvedAddr.equals(activeBindAddress)
                && sourcesKey().equals(activeSourcesKey)) {
            return true;
        }
        if (newPort == activePort && resolvedAddr.equals(activeBindAddress)) {
            // 仅白名单变化：重建通道使新的 pipeline 过滤器生效
            refreshAllowedRanges();
            rebuildChannel();
            return true;
        }
        int previous = activePort;
        String previousAddr = activeBindAddress;
        closeChannels();
        String addr = resolvedAddr;
        if (bindTo(newPort, addr)) {
            log.info("Syslog UDP 接收器已重绑: {}:{} -> {}:{}", previousAddr, previous, addr, newPort);
            return true;
        }
        // 新端口绑定失败，回滚到旧端口
        if (previous > 0 && bindTo(previous, previousAddr)) {
            log.warn("Syslog UDP 重绑端口 {} 失败，已回滚到 {}:{}", newPort, previousAddr, previous);
        }
        return false;
    }

    /** 重建当前监听通道（白名单等 pipeline 级配置变更时复用端口重开） */
    private void rebuildChannel() {
        if (channels.isEmpty()) {
            return;
        }
        try {
            closeChannels();
            if (!bindTo(activePort, activeBindAddress)) {
                log.error("Syslog UDP 通道重建失败");
            }
        } catch (Exception e) {
            log.error("Syslog UDP 通道重建异常: {}", e.getMessage());
        }
    }

    private void closeChannels() {
        List<Channel> old = channels;
        channels = List.of();
        for (Channel ch : old) {
            try { ch.close().syncUninterruptibly(); } catch (Exception ignored) { }
        }
    }

    @PreDestroy
    public void stop() {
        closeChannels();
        if (group != null) group.shutdownGracefully();
        log.info("Syslog 接收器已停止");
    }

}
