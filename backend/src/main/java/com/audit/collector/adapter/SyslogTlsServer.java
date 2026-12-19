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
import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.SslProvider;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Syslog over TLS 接收服务（RFC 5425），监听 TCP 601。
 *
 * <p>证书策略：优先加载配置的 PKCS12 keystore；不存在时用 keytool 自动生成自签证书
 * （CN 为平台绑定地址），保证开箱可用。生产应通过环境变量注入正式 CA 签发证书的 keystore。
 * 解码与入湖链路复用 SyslogDecoder + SyslogChannelHandler，仅网络层多了 TLS 加密。
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SyslogTlsServer {

    private final SyslogChannelHandler syslogChannelHandler;
    private final ReceiverPortResolver receiverPortResolver;

    @Value("${netty.syslog.tls-enabled:true}")
    private boolean tlsEnabled;

    @Value("${netty.syslog.tls-port:601}")
    private int tlsPort;

    @Value("${netty.syslog.bind-address:0.0.0.0}")
    private String bindAddress;

    @Value("${netty.syslog.worker-threads:4}")
    private int workerThreads;

    @Value("${netty.syslog.allowed-sources:}")
    private String allowedSources;

    @Value("${netty.syslog.tls.keystore:${AUDIT_HOME:/opt/log-audit}/backend/syslog-tls.p12}")
    private String keystorePath;

    /** 口令留空时由支撑类在 keystore 同目录生成属主只读随机口令文件，不再使用硬编码默认值 */
    @Value("${netty.syslog.tls.password:}")
    private String keystorePassword;

    @Value("${netty.syslog.tls.alias:syslogtls}")
    private String keyAlias;

    private List<String> allowedRanges = List.of();
    private EventLoopGroup bossGroup;
    private EventLoopGroup workerGroup;
    private volatile Channel serverChannel;
    private volatile int activePort = -1;
    private volatile String activeBindAddress = "0.0.0.0";
    /** 当前生效的可信源白名单（规范化串），用于判断配置是否真的发生变化 */
    private volatile String activeSourcesKey = "";
    private volatile SslContext sslContext;

    @PostConstruct
    public void start() {
        if (!tlsEnabled) {
            log.info("Syslog TLS 接收器已禁用（netty.syslog.tls-enabled=false）");
            return;
        }
        Thread t = new Thread(this::doStart, "netty-syslog-tls-bootstrap");
        t.setDaemon(true);
        t.start();
    }

    private void doStart() {
        try {
            sslContext = buildSslContext();
            bossGroup = new NioEventLoopGroup(1);
            workerGroup = new NioEventLoopGroup(Math.max(2, workerThreads));
            int port = receiverPortResolver.resolvePort(CollectProtocol.SYSLOG_TLS, tlsPort, "netty.syslog.tls-port");
            String addr = receiverPortResolver.resolveBindAddress(bindAddress);
            if (!bindTo(port, addr)) {
                if (port != tlsPort) {
                    log.warn("Syslog TLS 绑定端口 {} 失败，回落默认端口 {}", port, tlsPort);
                    bindTo(tlsPort, addr);
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Exception e) {
            log.error("Syslog TLS 接收器启动失败: {}", e.getMessage(), e);
        }
    }

    /** 解析可信源白名单（sys_config 覆盖优先，回落 env/yml） */
    private void refreshAllowedRanges() {
        String sources = receiverPortResolver.resolveAllowedSources(allowedSources);
        if (sources != null && !sources.isBlank()) {
            allowedRanges = Arrays.stream(sources.split(","))
                    .map(String::trim).filter(s -> !s.isEmpty()).collect(Collectors.toList());
            log.info("Syslog TLS 可信源白名单已启用: {}", allowedRanges);
        } else {
            allowedRanges = List.of();
            log.info("Syslog TLS 可信源白名单未启用（不限制来源）");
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
                            p.addLast(sslContext.newHandler(ch.alloc()));
                            if (!allowedRanges.isEmpty()) {
                                p.addLast(new ChannelInboundHandlerAdapter() {
                                    @Override
                                    public void channelActive(ChannelHandlerContext ctx) {
                                        String ip = IpUtils.normalize(
                                                ((InetSocketAddress) ctx.channel().remoteAddress()).getAddress().getHostAddress());
                                        if (!IpUtils.inAny(allowedRanges, ip)) {
                                            log.debug("拒绝非可信源的 Syslog TLS 连接: {}", ip);
                                            ctx.close();
                                            return;
                                        }
                                        ctx.fireChannelActive();
                                    }
                                });
                            }
                            p.addLast(new SyslogTlsDecoder());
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
            log.info("Syslog TLS 接收器启动成功（RFC 5425），监听 {}:{}", bindAddr, port);
            return true;
        } catch (Exception e) {
            log.error("Syslog TLS 接收器绑定端口 {} 失败: {}", port, e.getMessage());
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
        if (!tlsEnabled || newPort < 1 || newPort > 65535) {
            return false;
        }
        if (bossGroup == null) {
            return false;
        }
        String resolvedAddr = receiverPortResolver.resolveBindAddress(bindAddress);
        // 端口、绑定地址、可信源都未变化：直接返回，避免重建 TLS 监听通道造成瞬时断连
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
            log.info("Syslog TLS 接收器已重绑: {}:{} -> {}:{}", previousAddr, previous, addr, newPort);
            return true;
        }
        if (previous > 0 && bindTo(previous, previousAddr)) {
            log.warn("Syslog TLS 重绑端口 {} 失败，已回滚到 {}:{}", newPort, previousAddr, previous);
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
                log.error("Syslog TLS 通道重建失败");
            }
        } catch (Exception e) {
            log.error("Syslog TLS 通道重建异常: {}", e.getMessage());
        }
    }

    /** 加载 keystore；不存在则自动生成自签证书 */
    private SslContext buildSslContext() throws Exception {
        Path path = Path.of(keystorePath);
        if (!Files.exists(path)) {
            generateSelfSigned(path);
        }
        SyslogTlsKeystoreSupport.hardenOwnerOnly(path);
        char[] pwd = SyslogTlsKeystoreSupport.resolvePassword(keystorePassword, path);
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream in = new FileInputStream(path.toFile())) {
            ks.load(in, pwd);
        }
        PrivateKey key = (PrivateKey) ks.getKey(keyAlias, pwd);
        X509Certificate cert = (X509Certificate) ks.getCertificate(keyAlias);
        if (key == null || cert == null) {
            throw new IllegalStateException("keystore 中未找到别名为 " + keyAlias + " 的私钥/证书");
        }
        return SslContextBuilder.forServer(key, cert)
                .sslProvider(SslProvider.JDK)
                .build();
    }

    /** 用 keytool 生成 2048 位 RSA 自签证书，有效期 10 年 */
    private void generateSelfSigned(Path path) throws Exception {
        Path parent = path.toAbsolutePath().getParent();
        if (parent != null) Files.createDirectories(parent);
        String cn = "0.0.0.0".equals(bindAddress) ? "log-audit-syslog" : bindAddress;
        // 口令通过环境变量传给 keytool（-storepass:env/-keypass:env），避免出现在进程命令行被 ps 读取
        String password = String.valueOf(SyslogTlsKeystoreSupport.resolvePassword(keystorePassword, path));
        List<String> cmd = List.of(
                "keytool", "-genkeypair",
                "-alias", keyAlias,
                "-keyalg", "RSA", "-keysize", "2048",
                "-storetype", "PKCS12",
                "-keystore", path.toAbsolutePath().toString(),
                "-storepass:env", "SYSLOG_TLS_GENERATED_PASS",
                "-keypass:env", "SYSLOG_TLS_GENERATED_PASS",
                "-validity", "3650",
                "-dname", "CN=" + cn + ", OU=LogAudit, O=Audit, L=Local, C=CN");
        log.info("未找到 Syslog TLS 证书，自动生成自签证书: {}", path.toAbsolutePath());
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.environment().put("SYSLOG_TLS_GENERATED_PASS", password);
        pb.redirectErrorStream(true);
        Process p = pb.start();
        String output;
        try (InputStream in = p.getInputStream()) {
            output = new String(in.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
        }
        int rc = p.waitFor();
        if (rc != 0) throw new IllegalStateException("keytool 生成证书失败: " + output);
        SyslogTlsKeystoreSupport.hardenOwnerOnly(path);
        log.info("自签证书已生成（CN={}），生产环境建议替换为 CA 签发证书", cn);
    }

    @PreDestroy
    public void stop() {
        if (serverChannel != null) serverChannel.close();
        if (workerGroup != null) workerGroup.shutdownGracefully();
        if (bossGroup != null) bossGroup.shutdownGracefully();
    }
}
