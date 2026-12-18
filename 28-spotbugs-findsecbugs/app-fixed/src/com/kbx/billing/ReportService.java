package com.kbx.billing;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;

/** Monthly PDF reports and saved report settings, confined to the reports folder. */
public final class ReportService {
    private final Path baseDir;

    public ReportService(File baseDir) throws IOException {
        this.baseDir = baseDir.toPath().toRealPath();
    }

    private Path inside(String name) throws IOException {
        Path p = baseDir.resolve(name).normalize();
        if (!p.startsWith(baseDir)) {
            throw new IOException("path leaves the reports folder: " + name);
        }
        return p;
    }

    public byte[] read(String name) throws Exception {
        return Files.readAllBytes(inside(name));
    }

    public Process toText(String name) throws Exception {
        return new ProcessBuilder("pdftotext", inside(name).toString()).start();
    }

    /** Settings are a plain properties file now, not a serialized Java object. */
    public Properties loadSettings(String name) throws Exception {
        Properties props = new Properties();
        try (InputStream in = Files.newInputStream(inside(name))) {
            props.load(in);
        }
        return props;
    }
}
