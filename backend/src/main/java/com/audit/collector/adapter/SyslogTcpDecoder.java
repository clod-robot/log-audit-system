package com.audit.collector.adapter;

import com.audit.netty.SyslogMessage;
import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelHandlerContext;
import io.netty.handler.codec.ByteToMessageDecoder;
import lombok.extern.slf4j.Slf4j;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Syslog TCP 解码器：兼容 RFC6587 非透传模式（\n 分隔）与厂商常见的流式输出。
 */
@Slf4j
public class SyslogTcpDecoder extends ByteToMessageDecoder {

    private static final int MAX_BUFFER = 1024 * 1024;
    private static final int MAX_LINE = 65535;

    @Override
    protected void decode(ChannelHandlerContext ctx, ByteBuf in, List<Object> out) {
        int readable = in.readableBytes();
        if (readable <= 0) {
            return;
        }
        if (readable > MAX_BUFFER) {
            log.warn("丢弃异常 Syslog TCP 缓冲，长度={} bytes", readable);
            in.skipBytes(readable);
            return;
        }
        int start = in.readerIndex();
        int end = -1;
        for (int i = start; i < start + readable; i++) {
            if (in.getByte(i) == '\n') {
                end = i;
                break;
            }
        }
        if (end < 0) {
            if (readable > MAX_LINE) {
                // 超长且无换行：按最大帧截断解析，避免无限累积内存
                end = start + MAX_LINE;
            } else {
                return;
            }
        }
        int len = end - start;
        String raw = in.toString(start, len, StandardCharsets.UTF_8).trim();
        in.readerIndex(end + 1 <= start + readable ? end + 1 : start + readable);
        if (raw.isEmpty()) {
            return;
        }
        String ip = "";
        if (ctx.channel().remoteAddress() instanceof InetSocketAddress addr && addr.getAddress() != null) {
            ip = addr.getAddress().getHostAddress();
        }
        try {
            SyslogMessage msg = com.audit.netty.SyslogDecoder.parse(raw, ip);
            if (msg != null) {
                msg.setTransport("TCP");
                out.add(msg);
            }
        } catch (Exception e) {
            log.warn("Syslog TCP 解码失败: {}", e.getMessage());
        }
    }
}
