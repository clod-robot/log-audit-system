package com.audit.collector.adapter;

import com.audit.collector.core.ReceiverPortResolver;
import com.audit.collector.model.CollectProtocol;
import com.audit.netty.SyslogChannelHandler;
import com.audit.utils.IpUtils;
import io.netty.bootstrap.ServerBootstrap;
import io.netty.channel.*;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.SocketChannel;
import io.netty.channel.socket.nio.NioServerSocketChannel;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.net.InetSocketAddress;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Syslog TCP 接收服务（RFC6587 非透传帧）。
 * <p>
 * 与既有 UDP 接收器共用同一套解码/入湖链路（SyslogDecoder + SyslogChannelHandler），
 * 区别仅是网络层：TCP 提供可靠传输，适合安全设备把大量审计日志可靠外发。
 * <p>
 * 监听端口优先取 sys_config（接入协议页修改即时生效），支持运行期动态重绑。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class TcpSyslogServer {

    private final SyslogChannelHandler syslogChannelHandler;
    private final ReceiverPortResolver receiverPortResolver;

    @Value("${netty.syslog.enabled:true}")
    private boolean enabled;

    @Value("${netty.syslog.tcp-port:5141}")
    private int tcpPort;

    @Value("${netty.syslog.bind-address:0.0.0.0}")
    private String bindAddress;

    @Value("${netty.syslog.worker-threads:4}")
    private int workerThreads;

    @Value("${netty.syslog.allowed-sources:}")
    private String allowedSources;

    private List<String> allowedRanges = List.of();
    private EventLoopGroup bossGroup;
    private EventLoopGroup workerGroup;
    private volatile Channel serverChannel;
    private volatile int activePort = -1;
    private volatile String activeBindAddress = "0.0.0.0";
    /** 当前生效的可信源白名单（规范化串），用于判断配置是否真的发生变化 */
    private volatile String activeSourcesKey = "";

    @PostConstruct
    public void start() {
        if (!enabled) {
            log.info("Syslog TCP 接收器已禁用");
            return;
        }
        Thread t = new Thread(this::doStart, "netty-syslog-tcp-bootstrap");
        t.setDaemon(true);
        t.start();
    }

    private void doStart() {
        bossGroup = new NioEventLoopGroup(1);
        workerGroup = new NioEventLoopGroup(Math.max(2, workerThreads));
        int port = receiverPortResolver.resolvePort(CollectProtocol.SYSLOG_TCP, tcpPort, "netty.syslog.tcp-port");
        String addr = receiverPortResolver.resolveBindAddress(bindAddress);
        if (!bindTo(port, addr)) {
            if (port != tcpPort) {
                log.warn("Syslog TCP 绑定端口 {} 失败，回落默认端口 {}", port, tcpPort);
                bindTo(tcpPort, addr);
            }
        }
    }

    /** 解析可信源白名单（sys_config 覆盖优先，回落 env/yml） */
    private void refreshAllowedRanges() {
        String sources = receiverPortResolver.resolveAllowedSources(allowedSources);
        if (sources != null && !sources.isBlank()) {
            allowedRanges = Arrays.stream(sources.split(","))
                    .map(String::trim).filter(s -> !s.isEmpty()).collect(Collectors.toList());
            log.info("Syslog TCP 可信源白名单已启用: {}", allowedRanges);
        } else {
            allowedRanges = List.of();
            log.info("Syslog TCP 可信源白名单未启用（不限制来源）");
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
            ServerBootstrap b = new ServerBootstrap();
            b.group(bossGroup, workerGroup)
                    .channel(NioServerSocketChannel.class)
                    .option(ChannelOption.SO_BACKLOG, 1024)
                    .childOption(ChannelOption.TCP_NODELAY, true)
                    .childOption(ChannelOption.SO_KEEPALIVE, true)
                    .childHandler(new ChannelInitializer<SocketChannel>() {
                        @Override
                        protected void initChannel(SocketChannel ch) {
                            ChannelPipeline p = ch.pipeline();
                            if (!allowedRanges.isEmpty()) {
                                p.addLast(new ChannelInboundHandlerAdapter() {
                                    @Override
                                    public void channelActive(ChannelHandlerContext ctx) throws Exception {
                                        String ip = IpUtils.normalize(
                                                ((InetSocketAddress) ctx.channel().remoteAddress()).getAddress().getHostAddress());
                                        if (!IpUtils.inAny(allowedRanges, ip)) {
                                            log.debug("拒绝非可信源的 Syslog TCP 连接: {}", ip);
                                            ctx.close();
                                            return;
                                        }
                                        super.channelActive(ctx);
                                    }
                                });
                            }
                            p.addLast(new SyslogTcpDecoder());
                            p.addLast(syslogChannelHandler);
                        }
                    });
            InetSocketAddress addr2 = "0.0.0.0".equals(bindAddr)
                    ? new InetSocketAddress(port)
                    : new InetSocketAddress(bindAddr, port);
            Channel ch = b.bind(addr2).sync().channel();
            serverChannel = ch;
            activePort = port;
            activeBindAddress = bindAddr;
            log.info("Syslog TCP 接收器启动成功，监听 {}:{}", bindAddr, port);
            return true;
        } catch (Exception e) {
            log.error("Syslog TCP 接收器绑定端口 {} 失败: {}", port, e.getMessage());
            return false;
        }
    }

    /**
     * 运行期动态重绑监听端口（改端口、绑定地址、白名单后调用，免重启）。
     * 重绑时同时从 sys_config 重新解析绑定地址与可信源白名单。
     *
     * @return true=重绑成功（或端口未变化）
     */
    public synchronized boolean rebind(int newPort) {
        if (!enabled || newPort < 1 || newPort > 65535) {
            return false;
        }
        if (bossGroup == null) {
            return false;
        }
        String resolvedAddr = receiverPortResolver.resolveBindAddress(bindAddress);
        // 端口、绑定地址、可信源都未变化：直接返回，避免重建监听通道造成瞬时断连
        if (newPort == activePort && resolvedAddr.equals(activeBindAddress)
                && sourcesKey().equals(activeSourcesKey)) {
            return true;
        }
        if (newPort == activePort && resolvedAddr.equals(activeBindAddress)) {
            // 仅白名单变化：重建通道使新的 pipeline 过滤器生效
            refreshAllowedRanges();
            rebuildServerChannel();
            return true;
        }
        int previous = activePort;
        String previousAddr = activeBindAddress;
        Channel old = serverChannel;
        if (old != null) {
            old.close().syncUninterruptibly();
            serverChannel = null;
        }
        String addr = resolvedAddr;
        if (bindTo(newPort, addr)) {
            log.info("Syslog TCP 接收器已重绑: {}:{} -> {}:{}", previousAddr, previous, addr, newPort);
            return true;
        }
        if (previous > 0 && bindTo(previous, previousAddr)) {
            log.warn("Syslog TCP 重绑端口 {} 失败，已回滚到 {}:{}", newPort, previousAddr, previous);
        }
        return false;
    }

    /** 重建当前监听通道（白名单等 pipeline 级配置变更时复用端口重开） */
    private void rebuildServerChannel() {
        Channel old = serverChannel;
        if (old == null) {
            return;
        }
        try {
            old.close().syncUninterruptibly();
            serverChannel = null;
            if (!bindTo(activePort, activeBindAddress)) {
                log.error("Syslog TCP 通道重建失败");
            }
        } catch (Exception e) {
            log.error("Syslog TCP 通道重建异常: {}", e.getMessage());
        }
    }

    @PreDestroy
    public void stop() {
        if (serverChannel != null) {
            serverChannel.close();
        }
        if (bossGroup != null) {
            bossGroup.shutdownGracefully();
        }
        if (workerGroup != null) {
            workerGroup.shutdownGracefully();
        }
        log.info("Syslog TCP 接收器已停止");
    }
}
