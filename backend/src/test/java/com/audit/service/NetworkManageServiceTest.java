package com.audit.service;

import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/** BUG-11：子进程管道并发读取、有界缓冲、超时杀进程树与明确错误。 */
class NetworkManageServiceTest {

    private final NetworkManageService service = new NetworkManageService();

    @Test
    void capturesStdoutAndStderrConcurrently() {
        SettingsService.ProcResult r = service.run(
                List.of("cmd", "/c", "echo hello-out & echo hello-err 1>&2"), 5000, 4096);
        assertEquals(0, r.code, "正常命令应成功退出: " + r.output);
        assertTrue(r.output.contains("hello-out"));
        assertTrue(r.output.contains("hello-err"));
    }

    @Test
    void timeoutKillsProcessTreeAndReturnsExplicitError() throws Exception {
        Path marker = Path.of("target", "net-timeout-" + System.nanoTime() + ".txt").toAbsolutePath();
        Files.deleteIfExists(marker);
        // 子进程 ping 延迟 6 秒后写标记文件；若进程树未被清理，标记文件会被写出
        String command = "ping -n 6 127.0.0.1 > nul & echo leaked > \"" + marker + "\"";
        long t0 = System.currentTimeMillis();
        SettingsService.ProcResult r = service.run(List.of("cmd", "/c", command), 400, 4096);
        long elapsed = System.currentTimeMillis() - t0;

        assertEquals(-1, r.code);
        assertTrue(r.output.contains("timeout"), "超时应返回明确错误: " + r.output);
        assertTrue(elapsed < 4000, "超时后应尽快返回，不能永久阻塞，实际 " + elapsed + "ms");

        Thread.sleep(700);
        assertFalse(Files.exists(marker), "超时必须清理整棵进程树，子进程不应继续执行并写出标记文件");
        Files.deleteIfExists(marker);
    }

    @Test
    void largeOutputDoesNotDeadlockAndIsBounded() {
        String command = "for /L %i in (1,1,3000) do @echo 1234567890123456789012345678901234567890";
        long t0 = System.currentTimeMillis();
        SettingsService.ProcResult r = service.run(List.of("cmd", "/c", command), 15000, 4096);
        long elapsed = System.currentTimeMillis() - t0;

        assertEquals(0, r.code, "大输出命令不应因管道写满死锁: " + r.output);
        assertTrue(elapsed < 15000, "大输出应在超时前完成，实际 " + elapsed + "ms");
        assertTrue(r.output.length() <= 4096, "输出必须受有界缓冲限制，实际 " + r.output.length());
        assertTrue(r.output.startsWith("1234567890"), "应保留输出开头内容");
    }
}
