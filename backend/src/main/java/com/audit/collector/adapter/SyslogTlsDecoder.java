package com.audit.collector.adapter;

import com.audit.netty.SyslogDecoder;
import com.audit.netty.SyslogMessage;
import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelHandlerContext;
import io.netty.handler.codec.ByteToMessageDecoder;
import lombok.extern.slf4j.Slf4j;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * Syslog over TLS 解码器（RFC 5425 / RFC 6587 octet-counting 帧）。
 *
 * <p>RFC 5425 推荐用 octet-counting 帧（{@code <len> <msg>}，如 {@code 42 <165>Aug 5 ...}），
 * 但部分设备仍按非透传模式用换行分隔。这里两种都兼容：
 * 帧首字节为数字时按长度计数解析，否则回退到换行分隔。
 */
@Slf4j
public class SyslogTlsDecoder extends ByteToMessageDecoder {

    private static final int MAX_BUFFER = 1024 * 1024;
    private static final int MAX_FRAME = 65535;

    @Override
    protected void decode(ChannelHandlerContext ctx, ByteBuf in, List<Object> out) {
        int readable = in.readableBytes();
        if (readable <= 0) return;
        if (readable > MAX_BUFFER) {
            log.warn("丢弃异常 Syslog TLS 缓冲，长度={} bytes", readable);
            in.skipBytes(readable);
            return;
        }
        int start = in.readerIndex();
        int first = in.getByte(start);
        if (first >= '0' && first <= '9') {
            decodeOctetCounting(ctx, in, start, readable, out);
        } else {
            decodeLineBased(ctx, in, start, readable, out);
        }
    }

    /** RFC 6587 3.4.2 octet-counting：LEN SP MSG */
    private void decodeOctetCounting(ChannelHandlerContext ctx, ByteBuf in, int start, int readable, List<Object> out) {
        int sp = -1;
        for (int i = start; i < start + Math.min(readable, 12); i++) {
            if (in.getByte(i) == ' ') { sp = i; break; }
        }
        if (sp < 0) {
            if (readable > 12) { in.skipBytes(readable); log.warn("Syslog TLS 长度前缀异常，丢弃缓冲"); }
            return;
        }
        int len;
        try {
            len = Integer.parseInt(in.toString(start, sp - start, StandardCharsets.US_ASCII));
        } catch (NumberFormatException e) {
            in.skipBytes(sp - start + 1);
            return;
        }
        if (len <= 0 || len > MAX_FRAME) {
            in.skipBytes(sp - start + 1);
            log.warn("Syslog TLS 帧长度非法: {}", len);
            return;
        }
        int msgStart = sp + 1;
        if (readable < msgStart - start + len) return; // 等待完整帧
        String raw = in.toString(msgStart, len, StandardCharsets.UTF_8).trim();
        in.readerIndex(msgStart + len);
        emit(ctx, raw, out);
    }

    /** 回退：非透传模式，换行分隔 */
    private void decodeLineBased(ChannelHandlerContext ctx, ByteBuf in, int start, int readable, List<Object> out) {
        int end = -1;
        for (int i = start; i < start + readable; i++) {
            if (in.getByte(i) == '\n') { end = i; break; }
        }
        if (end < 0) {
            if (readable > MAX_FRAME) end = start + MAX_FRAME;
            else return;
        }
        String raw = in.toString(start, end - start, StandardCharsets.UTF_8).trim();
        in.readerIndex(Math.min(end + 1 <= start + readable ? end + 1 : start + readable, start + readable));
        emit(ctx, raw, out);
    }

    private void emit(ChannelHandlerContext ctx, String raw, List<Object> out) {
        if (raw.isEmpty()) return;
        try {
            String ip = "";
            if (ctx.channel().remoteAddress() instanceof InetSocketAddress addr && addr.getAddress() != null) {
                ip = addr.getAddress().getHostAddress();
            }
            SyslogMessage msg = SyslogDecoder.parse(raw, ip);
            if (msg != null) {
                msg.setTransport("TCP/TLS");
                out.add(msg);
            }
        } catch (Exception e) {
            log.warn("Syslog TLS 解码失败: {}", e.getMessage());
        }
    }
}
