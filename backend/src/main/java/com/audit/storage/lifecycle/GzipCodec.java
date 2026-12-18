package com.audit.storage.lifecycle;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

/**
 * GZIP 压缩编解码（可指定压缩级别，流式处理大文件）
 */
public final class GzipCodec {

    private static final int BUFFER = 64 * 1024;

    private GzipCodec() {
    }

    public static OutputStream newOutput(OutputStream target, int level) throws IOException {
        return new LevelGzipOutputStream(target, level);
    }

    public static byte[] compress(byte[] data, int level) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream(Math.max(64, data.length / 3));
        try (OutputStream out = newOutput(bos, level)) {
            out.write(data);
        }
        return bos.toByteArray();
    }

    public static byte[] decompress(byte[] data) throws IOException {
        try (InputStream in = new GZIPInputStream(new ByteArrayInputStream(data), BUFFER)) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream(Math.max(1024, data.length * 4));
            byte[] buffer = new byte[BUFFER];
            int read;
            while ((read = in.read(buffer)) > 0) {
                bos.write(buffer, 0, read);
            }
            return bos.toByteArray();
        }
    }

    public static InputStream open(Path file) throws IOException {
        return new GZIPInputStream(Files.newInputStream(file), BUFFER);
    }

    private static final class LevelGzipOutputStream extends GZIPOutputStream {

        LevelGzipOutputStream(OutputStream out, int level) throws IOException {
            super(out, BUFFER);
            this.def.setLevel(Math.max(1, Math.min(9, level)));
        }
    }
}
