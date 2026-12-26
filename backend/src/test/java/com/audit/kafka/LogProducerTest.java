package com.audit.kafka;

import org.junit.jupiter.api.Test;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.support.SendResult;

import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/** REL-02：send 返回 CompletableFuture，异步异常不被吞掉。 */
class LogProducerTest {

    @Test
    @SuppressWarnings("unchecked")
    void sendReturnsFutureAndPropagatesAsyncFailure() throws Exception {
        KafkaTemplate<String, Object> template = mock(KafkaTemplate.class);
        LogProducer producer = new LogProducer(template);

        CompletableFuture<SendResult<String, Object>> okFuture = CompletableFuture.completedFuture(null);
        when(template.send(eq("t1"), eq("k"), eq("v"))).thenReturn(okFuture);
        CompletableFuture<SendResult<String, Object>> ok = producer.send("t1", "k", "v");
        assertNotNull(ok);
        assertSame(okFuture, ok);
        assertNull(ok.get());

        when(template.send(eq("t2"), eq("k"), eq("v")))
                .thenReturn(CompletableFuture.failedFuture(new RuntimeException("broker down")));
        CompletableFuture<SendResult<String, Object>> failed = producer.send("t2", "k", "v");
        assertTrue(failed.isCompletedExceptionally(), "异步发送失败必须通过 Future 暴露");
        assertThrows(Exception.class, failed::get);

        when(template.send(eq("t3"), eq("k"), eq("v"))).thenThrow(new RuntimeException("sync down"));
        CompletableFuture<SendResult<String, Object>> syncFailed = producer.send("t3", "k", "v");
        assertTrue(syncFailed.isCompletedExceptionally(), "同步异常也必须封装为失败 Future");
    }
}
