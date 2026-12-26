package com.audit.collector.netflow;

import com.audit.collector.core.IngestPipeline;
import com.audit.collector.core.ReceiverPortResolver;
import com.audit.concurrent.MetricsCollector;
import io.netty.buffer.Unpooled;
import io.netty.channel.embedded.EmbeddedChannel;
import io.netty.channel.socket.DatagramPacket;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** NetFlow 接收器：业务线程池过载拒绝不阻塞 IO 线程、同步绑定失败抛异常、inactive 健康状态更新。 */
class NettyNetflowServerTest {

    private static byte[] v5Packet() {
        ByteBuffer b = ByteBuffer.allocate(24 + 48).order(ByteOrder.BIG_ENDIAN);
        b.putShort((short) 5).putShort((short) 1).putInt(1000).putInt(1_700_000_000)
                .putInt(0).putInt(1).put((byte) 0).put((byte) 0).putShort((short) 0);
        b.put((byte) 192).put((byte) 168).put((byte) 1).put((byte) 1);
        b.put((byte) 10).put((byte) 0).put((byte) 0).put((byte) 1);
        b.put((byte) 0).put((byte) 0).put((byte) 0).put((byte) 0);
        b.putShort((short) 1).putShort((short) 2).putInt(10).putInt(1000)
                .putInt(800).putInt(900).putShort((short) 1234).putShort((short) 443)
                .put((byte) 0).put((byte) 0x18).put((byte) 6).put((byte) 0)
                .putShort((short) 1).putShort((short) 2)
                .put((byte) 24).put((byte) 24).putShort((short) 0);
        return b.array();
    }

    private static void writePacket(EmbeddedChannel channel, byte[] bytes) {
        InetSocketAddress sender = new InetSocketAddress("127.0.0.1", 40000);
        InetSocketAddress recipient = new InetSocketAddress("127.0.0.1", 2055);
        channel.writeInbound(new DatagramPacket(Unpooled.wrappedBuffer(bytes), recipient, sender));
    }

    private static void setField(Object target, String name, Object value) throws Exception {
        Field f = target.getClass().getDeclaredField(name);
        f.setAccessible(true);
        f.set(target, value);
    }

    @Test
    void overloadRejectsAndCountsWithoutBlockingIoThread() throws Exception {
        IngestPipeline pipeline = mock(IngestPipeline.class);
        ReceiverPortResolver resolver = mock(ReceiverPortResolver.class);
        MetricsCollector metrics = new MetricsCollector();
        NettyNetflowServer server = new NettyNetflowServer(pipeline, metrics, resolver, 1, 1);

        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        doAnswer(inv -> {
            started.countDown();
            release.await(5, TimeUnit.SECONDS);
            return null;
        }).when(pipeline).ingest(any(), any());

        EmbeddedChannel channel = new EmbeddedChannel(server.new Handler(List.of()));
        try {
            writePacket(channel, v5Packet());
            assertTrue(started.await(2, TimeUnit.SECONDS), "业务线程应已开始处理首个报文");
            writePacket(channel, v5Packet()); // 占满容量为 1 的队列
            long t0 = System.nanoTime();
            writePacket(channel, v5Packet()); // 队列已满 -> 拒绝并丢弃
            long elapsedMs = (System.nanoTime() - t0) / 1_000_000L;
            assertTrue(elapsedMs < 500, "IO 线程不应被业务处理阻塞，实际耗时 " + elapsedMs + "ms");
            assertEquals(1, server.getRejectedCount(), "过载报文应计入拒绝计数");
            assertEquals(1L, metrics.get("netflow.worker_rejected"));
        } finally {
            release.countDown();
            channel.finishAndReleaseAll();
            server.stop();
        }
    }

    @Test
    void bindFailureThrowsAndKeepsServerUnhealthy() throws Exception {
        IngestPipeline pipeline = mock(IngestPipeline.class);
        ReceiverPortResolver resolver = mock(ReceiverPortResolver.class);
        when(resolver.resolvePort(any(), anyInt(), anyString())).thenReturn(70000);
        when(resolver.resolveBindAddress(anyString())).thenReturn("127.0.0.1");
        NettyNetflowServer server = new NettyNetflowServer(pipeline, new MetricsCollector(), resolver);
        configureEnabled(server);
        try {
            assertThrows(IllegalStateException.class, server::start, "绑定失败必须让启动失败而不是静默 ready");
            assertFalse(server.isHealthy());
        } finally {
            server.stop();
        }
    }

    @Test
    void successfulBindMarksHealthyAndChannelInactiveMarksUnhealthy() throws Exception {
        IngestPipeline pipeline = mock(IngestPipeline.class);
        ReceiverPortResolver resolver = mock(ReceiverPortResolver.class);
        when(resolver.resolvePort(any(), anyInt(), anyString())).thenReturn(0);
        when(resolver.resolveBindAddress(anyString())).thenReturn("127.0.0.1");
        NettyNetflowServer server = new NettyNetflowServer(pipeline, new MetricsCollector(), resolver);
        configureEnabled(server);
        try {
            server.start();
            assertTrue(server.isHealthy(), "同步绑定成功后应标记健康");

            EmbeddedChannel channel = new EmbeddedChannel(server.new Handler(List.of()));
            channel.close();
            channel.runPendingTasks();
            assertFalse(server.isHealthy(), "通道 inactive 后健康状态应置为 false");
        } finally {
            server.stop();
        }
    }

    @Test
    void springConstructorIsExplicitWhenMultipleConstructorsExist() {
        long ctors = java.util.Arrays.stream(NettyNetflowServer.class.getDeclaredConstructors())
                .filter(c -> java.lang.reflect.Modifier.isPublic(c.getModifiers())).count();
        assertTrue(ctors >= 1);
        boolean autowired = java.util.Arrays.stream(NettyNetflowServer.class.getDeclaredConstructors())
                .anyMatch(c -> c.isAnnotationPresent(org.springframework.beans.factory.annotation.Autowired.class));
        assertTrue(autowired, "多构造函数 Spring Bean 必须显式标注 @Autowired，避免容器寻找默认构造函数失败");
    }

    private static void configureEnabled(NettyNetflowServer server) throws Exception {
        setField(server, "enabled", true);
        setField(server, "udpPort", 2055);
        setField(server, "bindAddress", "127.0.0.1");
        setField(server, "allowedSources", "");
        setField(server, "maxPacketBytes", 65535);
        setField(server, "maxRecords", 1000);
    }
}
