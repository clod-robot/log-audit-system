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

import java.net.InetAddress;
import java.net.InetSocketAddress;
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

    private final SyslogChannelHandler syslogChannelHandler;
    private final ReceiverPortResolver receiverPortResolver;

    private List<String> allowedRanges = List.of();
    private EventLoopGroup group;
    private volatile Channel channel;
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
        try {
            Bootstrap bootstrap = new Bootstrap();
            bootstrap.group(group)
                    .channel(NioDatagramChannel.class)
                    .option(ChannelOption.SO_BROADCAST, false)   // 安全修复：不接收广播包
                    .option(ChannelOption.SO_RCVBUF, 1024 * 1024)
                    .handler(new ChannelInitializer<NioDatagramChannel>() {
                        @Override
                        protected void initChannel(NioDatagramChannel ch) {
                            ChannelPipeline p = ch.pipeline();
                            // 安全修复：源 IP 白名单过滤器（放在解码器之前）
                            if (!allowedRanges.isEmpty()) {
                                p.addLast(new SimpleChannelInboundHandler<DatagramPacket>(false) {
                                    @Override
                                    protected void channelRead0(ChannelHandlerContext ctx, DatagramPacket packet) {
                                        String ip = IpUtils.normalize(packet.sender().getAddress().getHostAddress());
                                        if (IpUtils.inAny(allowedRanges, ip)) {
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
            InetSocketAddress bindAddr2 = "0.0.0.0".equals(bindAddr)
                    ? new InetSocketAddress(port)
                    : new InetSocketAddress(InetAddress.getByName(bindAddr), port);
            Channel ch = bootstrap.bind(bindAddr2).sync().channel();
            channel = ch;
            activePort = port;
            activeBindAddress = bindAddr;
            log.info("Syslog UDP 接收器启动成功，监听 {}:{}", bindAddr, port);
            return true;
        } catch (Exception e) {
            log.error("Syslog UDP 接收器绑定端口 {} 失败: {}", port, e.getMessage());
            return false;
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
        Channel old = channel;
        if (old != null) {
            old.close().syncUninterruptibly();
            channel = null;
        }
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
        Channel old = channel;
        if (old == null) {
            return;
        }
        try {
            old.close().syncUninterruptibly();
            channel = null;
            if (!bindTo(activePort, activeBindAddress)) {
                log.error("Syslog UDP 通道重建失败");
            }
        } catch (Exception e) {
            log.error("Syslog UDP 通道重建异常: {}", e.getMessage());
        }
    }

    @PreDestroy
    public void stop() {
        if (channel != null) channel.close();
        if (group != null) group.shutdownGracefully();
        log.info("Syslog 接收器已停止");
    }
}
