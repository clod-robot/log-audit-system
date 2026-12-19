package com.audit.storage.lifecycle;

import com.audit.storage.lifecycle.backup.LocalBackupTarget;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 路径穿越回归：归档清单路径与在线扩容路径必须限制在配置的存储根内。
 */
class StoragePathGuardTest {

    @TempDir
    Path tempDir;

    private LifecycleStorageProperties props(Path archiveDir) {
        LifecycleStorageProperties p = new LifecycleStorageProperties();
        p.setArchiveDir(archiveDir.toString());
        p.setVolumes(new ArrayList<>(List.of()));
        p.setAllowedVolumeRoots(new ArrayList<>(List.of()));
        return p;
    }

    @Test
    void requireStorageFile_acceptsFileUnderArchiveRoot() {
        Path archive = tempDir.resolve("data/archive");
        LifecycleStorageProperties p = props(archive);
        Path ok = archive.resolve("2026/12/18/audit-20261218.log.gz");
        assertEquals(ok.toAbsolutePath().normalize(), p.requireStorageFile(ok.toString()));
    }

    @Test
    void requireStorageFile_rejectsTraversalAndOutsidePaths() {
        Path archive = tempDir.resolve("data/archive");
        LifecycleStorageProperties p = props(archive);
        assertThrows(IllegalArgumentException.class,
                () -> p.requireStorageFile(archive.resolve("../../etc/passwd").toString()));
        assertThrows(IllegalArgumentException.class,
                () -> p.requireStorageFile(tempDir.resolve("other/x.gz").toString()));
        assertThrows(IllegalArgumentException.class, () -> p.requireStorageFile("/etc/passwd"));
        assertThrows(IllegalArgumentException.class, () -> p.requireStorageFile(" "));
        assertThrows(IllegalArgumentException.class, () -> p.requireStorageFile(archive.resolve("x\0.gz").toString()));
    }

    @Test
    void capacityService_allowsOnlyConfiguredRootsAndRejectsTraversal() throws IOException {
        Path archive = tempDir.resolve("data/archive");
        LifecycleStorageProperties p = props(archive);
        Files.createDirectories(archive);
        CapacityService svc = new CapacityService(p);

        // 主归档目录的父目录（temp/data）自动允许，且目录真正创建
        svc.addVolume(tempDir.resolve("data/vol2").toString());
        assertTrue(Files.isDirectory(tempDir.resolve("data/vol2")));

        // 白名单外路径必须拒绝且不得创建目录
        assertThrows(IllegalArgumentException.class, () -> svc.addVolume(tempDir.resolve("evil").toString()));
        assertFalse(Files.exists(tempDir.resolve("evil")));

        // 含 .. 的穿越写法直接拒绝
        assertThrows(IllegalArgumentException.class,
                () -> svc.addVolume(tempDir.resolve("data/../evil2").toString()));
        assertFalse(Files.exists(tempDir.resolve("evil2")));
    }

    @Test
    void localBackupTarget_rejectsTraversalFilenameAndAllowsArchiveId() throws IOException {
        LifecycleStorageProperties p = props(tempDir.resolve("data/archive"));
        p.getBackup().setLocalDir(tempDir.resolve("backup").toString());
        Path local = tempDir.resolve("src.log.gz");
        Files.writeString(local, "test-content");
        String sha = HashChain.sha256(local);
        LocalBackupTarget target = new LocalBackupTarget(p.getBackup());

        assertThrows(IOException.class,
                () -> target.upload(local, "../escape.log.gz", Files.size(local), sha));
        assertThrows(IOException.class,
                () -> target.upload(local, "sub/dir.log.gz", Files.size(local), sha));
        assertFalse(Files.exists(tempDir.resolve("escape.log.gz")));

        assertTrue(target.upload(local, "ARC-20261218-001.log.gz", Files.size(local), sha));
        assertTrue(Files.isRegularFile(tempDir.resolve("backup/ARC-20261218-001.log.gz")));
    }
}
