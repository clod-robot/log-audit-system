package com.audit.storage.lifecycle;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.file.FileStore;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 【策略 + 故障转移】存储容量监控与硬盘扩容
 *
 * <p>多卷配置下自动选择剩余空间最大的卷写入；达到严重阈值时提示扩容，
 * 并支持运行时通过接口追加新硬盘挂载点，无需重启（实现“在线扩容”）。</p>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CapacityService {

    private final LifecycleStorageProperties properties;

    /** 选择剩余空间最大的可写卷 */
    public Path resolveWriteRoot() {
        Path best = null;
        long bestUsable = -1;
        for (String root : properties.allRoots()) {
            try {
                Path path = ensureDirectory(root);
                FileStore store = Files.getFileStore(path);
                long usable = store.getUsableSpace();
                if (usable > bestUsable) {
                    bestUsable = usable;
                    best = path;
                }
            } catch (Exception e) {
                log.warn("存储卷不可用 {}: {}", root, e.getMessage());
            }
        }
        if (best == null) {
            try {
                best = ensureDirectory(properties.getArchiveDir());
            } catch (IOException e) {
                throw new IllegalStateException("无可写归档目录: " + properties.getArchiveDir(), e);
            }
        }
        return best;
    }

    /** 容量总览 */
    public Map<String, Object> status() {
        List<Map<String, Object>> roots = new ArrayList<>();
        boolean needExpansion = false;
        for (String root : properties.allRoots()) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("path", root);
            try {
                Path path = ensureDirectory(root);
                FileStore store = Files.getFileStore(path);
                long total = store.getTotalSpace();
                long usable = store.getUsableSpace();
                long used = Math.max(0, total - usable);
                double usedPercent = total <= 0 ? 0 : Math.round(used * 10000.0 / total) / 100.0;
                String level = level(usedPercent);
                item.put("totalBytes", total);
                item.put("usableBytes", usable);
                item.put("usedBytes", used);
                item.put("usedPercent", usedPercent);
                item.put("level", level);
                item.put("writable", Files.isWritable(path));
                if ("CRITICAL".equals(level)) {
                    needExpansion = true;
                }
            } catch (Exception e) {
                item.put("level", "UNAVAILABLE");
                item.put("error", e.getMessage());
            }
            roots.add(item);
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("roots", roots);
        result.put("warnPercent", properties.getCapacity().getWarnPercent());
        result.put("criticalPercent", properties.getCapacity().getCriticalPercent());
        result.put("autoExpand", properties.getCapacity().isAutoExpand());
        result.put("needExpansion", needExpansion && properties.getCapacity().isAutoExpand());
        result.put("suggestion", needExpansion
                ? "存储卷使用率已达严重阈值，请挂载新磁盘后调用 /storage/lifecycle/capacity/volumes 扩容"
                : "容量正常");
        return result;
    }

    /** 在线扩容：追加一个新存储卷 */
    public Map<String, Object> addVolume(String path) {
        if (path == null || path.isBlank()) {
            throw new IllegalArgumentException("存储卷路径不能为空");
        }
        try {
            Path normalized = ensureDirectory(path);
            String value = normalized.toString();
            if (!properties.getVolumes().contains(value)) {
                properties.getVolumes().add(value);
                log.info("存储卷已扩容: {}", value);
            }
        } catch (IOException e) {
            throw new IllegalArgumentException("存储卷不可用: " + path + "，" + e.getMessage(), e);
        }
        return status();
    }

    private String level(double usedPercent) {
        if (usedPercent >= properties.getCapacity().getCriticalPercent()) {
            return "CRITICAL";
        }
        if (usedPercent >= properties.getCapacity().getWarnPercent()) {
            return "WARN";
        }
        return "OK";
    }

    private static Path ensureDirectory(String root) throws IOException {
        Path path = Paths.get(root).toAbsolutePath().normalize();
        if (!Files.exists(path)) {
            Files.createDirectories(path);
        }
        return path;
    }
}
