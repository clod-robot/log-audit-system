package com.audit.collector.adapter;

import com.audit.collector.core.CollectStatsService;
import com.audit.collector.core.DatasourceConfigParser;
import com.audit.collector.core.IngestPipeline;
import com.audit.collector.core.LogNormalizer;
import com.audit.collector.entity.CollectDatasource;
import com.audit.collector.model.CollectProtocol;
import com.audit.collector.model.NormalizedLogEvent;
import com.fasterxml.jackson.databind.JsonNode;
import com.jcraft.jsch.ChannelSftp;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.Session;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.net.ftp.FTP;
import org.apache.commons.net.ftp.FTPClient;
import org.apache.commons.net.ftp.FTPFile;
import org.apache.commons.net.ftp.FTPSClient;
import org.springframework.stereotype.Component;

import java.io.BufferedInputStream;
import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.Vector;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * FTP / SFTP 文件采集：定时扫描远端目录，按文件名正则与时间窗口拉取新增日志文件，
 * 逐行归一化入湖。已处理文件以「文件名+大小+修改时间」指纹去重，避免重复采集。
 */
@Slf4j
@Component
public class FileTransferCollector extends AbstractPollingAdapter {

    /** datasourceId -> 已处理文件指纹 */
    private final Map<Long, Set<String>> processed = new ConcurrentHashMap<>();

    public FileTransferCollector(IngestPipeline pipeline, CollectStatsService statsService,
                                 DatasourceConfigParser configParser) {
        super(pipeline, statsService, configParser);
    }

    @Override
    public Set<CollectProtocol> protocols() {
        return EnumSet.of(CollectProtocol.FTP, CollectProtocol.SFTP);
    }

    @Override
    protected String protocolName() {
        return "FILE";
    }

    @Override
    protected int defaultIntervalSec() {
        return 300;
    }

    @Override
    protected void poll(CollectDatasource ds, JsonNode cfg) throws Exception {
        String host = DatasourceConfigParser.text(cfg, "host", ds.getHost());
        if (host == null) {
            throw new IllegalArgumentException("缺少 FTP/SFTP 主机地址");
        }
        int port = DatasourceConfigParser.integer(cfg, "port", ds.getPort() == null ? 0 : ds.getPort());
        if (port <= 0) {
            port = "SFTP".equalsIgnoreCase(ds.getProtocol()) ? 22 : 21;
        }
        String user = DatasourceConfigParser.text(cfg, "user", "anonymous");
        String password = DatasourceConfigParser.text(cfg, "password", "");
        String dir = DatasourceConfigParser.text(cfg, "remoteDir", ".");
        String patternText = DatasourceConfigParser.text(cfg, "filePattern", ".*\\.(log|txt|csv)$");
        Pattern pattern;
        try {
            pattern = Pattern.compile(patternText);
        } catch (PatternSyntaxException e) {
            throw new IllegalArgumentException("filePattern 非法: " + e.getMessage());
        }
        Charset charset = Charset.forName(DatasourceConfigParser.text(cfg, "encoding", "UTF-8"));
        int maxLines = Math.max(1, Math.min(DatasourceConfigParser.integer(cfg, "maxLinesPerPoll", 5000), 200000));
        boolean deleteAfter = DatasourceConfigParser.bool(cfg, "deleteAfterRead", false);

        if ("SFTP".equalsIgnoreCase(ds.getProtocol())) {
            pollSftp(ds, cfg, host, port, user, password, dir, pattern, charset, maxLines, deleteAfter);
        } else {
            pollFtp(ds, cfg, host, port, user, password, dir, pattern, charset, maxLines, deleteAfter);
        }
    }

    private void pollFtp(CollectDatasource ds, JsonNode cfg, String host, int port, String user, String password,
                         String dir, Pattern pattern, Charset charset, int maxLines, boolean deleteAfter)
            throws Exception {
        boolean ftps = DatasourceConfigParser.bool(cfg, "ftps", false);
        FTPClient client = ftps ? new FTPSClient() : new FTPClient();
        int timeout = DatasourceConfigParser.integer(cfg, "timeoutMs", 15000);
        try {
            client.setConnectTimeout(timeout);
            client.setDefaultTimeout(timeout);
            client.connect(host, port);
            client.setSoTimeout(timeout);
            if (!client.login(user, password)) {
                throw new IllegalStateException("FTP 登录失败: " + client.getReplyString());
            }
            client.enterLocalPassiveMode();
            client.setFileType(FTP.BINARY_FILE_TYPE);
            String encoding = DatasourceConfigParser.text(cfg, "serverEncoding", "UTF-8");
            client.setControlEncoding(encoding);
            if (!client.changeWorkingDirectory(dir)) {
                throw new IllegalStateException("FTP 目录不存在: " + dir);
            }
            FTPFile[] files = client.listFiles();
            for (FTPFile f : files) {
                if (!f.isFile() || !pattern.matcher(f.getName()).matches()) {
                    continue;
                }
                String key = f.getName() + "|" + f.getSize() + "|" + f.getTimestampInstant().toEpochMilli();
                if (processed.getOrDefault(ds.getId(), Set.of()).contains(key)) {
                    continue;
                }
                int lines;
                try (InputStream in = client.retrieveFileStream(f.getName())) {
                    if (in == null) {
                        log.warn("FTP 文件流打开失败: {}", f.getName());
                        continue;
                    }
                    lines = readLines(ds, in, charset, maxLines);
                } finally {
                    client.completePendingCommand();
                }
                markProcessed(ds.getId(), key);
                if (deleteAfter) {
                    client.deleteFile(f.getName());
                }
                log.info("FTP 采集完成: {} 行={}", f.getName(), lines);
            }
        } finally {
            if (client.isConnected()) {
                try {
                    client.logout();
                } catch (Exception ignored) {
                    // 忽略登出异常，继续关闭连接
                }
                client.disconnect();
            }
        }
    }

    private void pollSftp(CollectDatasource ds, JsonNode cfg, String host, int port, String user, String password,
                          String dir, Pattern pattern, Charset charset, int maxLines, boolean deleteAfter)
            throws Exception {
        JSch jsch = new JSch();
        String knownHosts = DatasourceConfigParser.text(cfg, "knownHosts", null);
        if (knownHosts != null) {
            jsch.setKnownHosts(knownHosts);
        }
        String privateKey = DatasourceConfigParser.text(cfg, "privateKey", null);
        if (privateKey != null) {
            String passphrase = DatasourceConfigParser.text(cfg, "privateKeyPassphrase", null);
            if (passphrase == null) {
                jsch.addIdentity(privateKey);
            } else {
                jsch.addIdentity(privateKey, passphrase);
            }
        }
        Session session = jsch.getSession(user, host, port);
        if (password != null && !password.isEmpty()) {
            session.setPassword(password);
        }
        boolean strict = DatasourceConfigParser.bool(cfg, "strictHostKeyChecking", false);
        if (!strict && knownHosts == null) {
            log.warn("SFTP 数据源[{}] 未启用 knownHosts 且未严格校验主机密钥，建议生产开启", ds.getSourceName());
        }
        session.setConfig("StrictHostKeyChecking", strict ? "yes" : "no");
        session.connect(DatasourceConfigParser.integer(cfg, "timeoutMs", 15000));
        ChannelSftp channel = (ChannelSftp) session.openChannel("sftp");
        try {
            channel.connect(DatasourceConfigParser.integer(cfg, "timeoutMs", 15000));
            @SuppressWarnings("unchecked")
            Vector<ChannelSftp.LsEntry> entries = channel.ls(dir);
            for (ChannelSftp.LsEntry entry : entries) {
                if (entry.getAttrs().isDir() || !pattern.matcher(entry.getFilename()).matches()) {
                    continue;
                }
                String key = entry.getFilename() + "|" + entry.getAttrs().getSize() + "|"
                        + (entry.getAttrs().getMTime() * 1000L);
                if (processed.getOrDefault(ds.getId(), Set.of()).contains(key)) {
                    continue;
                }
                String full = dir.endsWith("/") ? dir + entry.getFilename() : dir + "/" + entry.getFilename();
                int lines;
                try (InputStream in = channel.get(full)) {
                    lines = readLines(ds, in, charset, maxLines);
                }
                markProcessed(ds.getId(), key);
                if (deleteAfter) {
                    channel.rm(full);
                }
                log.info("SFTP 采集完成: {} 行={}", entry.getFilename(), lines);
            }
        } finally {
            channel.disconnect();
            session.disconnect();
        }
    }

    private int readLines(CollectDatasource ds, InputStream in, Charset charset, int maxLines) throws Exception {
        int count = 0;
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                new BufferedInputStream(in), charset))) {
            String line;
            while ((line = reader.readLine()) != null && count < maxLines) {
                if (line.isBlank()) {
                    continue;
                }
                NormalizedLogEvent ev = LogNormalizer.normalize(line, ds, null);
                if (ev != null) {
                    pipeline.ingest(ev, ds.getId());
                    count++;
                }
            }
        }
        return count;
    }

    private void markProcessed(Long datasourceId, String key) {
        Set<String> set = processed.computeIfAbsent(datasourceId, k -> ConcurrentHashMap.newKeySet());
        set.add(key);
        // 防止长期运行内存膨胀：超过 5 万个指纹后清理历史
        if (set.size() > 50_000) {
            Set<String> trimmed = new LinkedHashSet<>();
            int i = 0;
            for (String s : set) {
                if (i++ >= 10_000) {
                    break;
                }
                trimmed.add(s);
            }
            processed.put(datasourceId, ConcurrentHashMap.newKeySet());
            processed.get(datasourceId).addAll(trimmed);
        }
    }
}
