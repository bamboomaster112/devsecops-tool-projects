package com.kbx.billing;

import java.io.File;
import java.io.FileInputStream;
import java.io.ObjectInputStream;
import java.nio.file.Files;

/** Monthly PDF reports and saved report settings. */
public class ReportService {
    private final File baseDir;

    public ReportService(File baseDir) {
        this.baseDir = baseDir;
    }

    public byte[] read(String name) throws Exception {
        return Files.readAllBytes(new File(baseDir, name).toPath());
    }

    public Process toText(String name) throws Exception {
        return Runtime.getRuntime().exec(new String[] {"sh", "-c", "pdftotext " + name});
    }

    public Object loadSettings(String path) throws Exception {
        try (ObjectInputStream in = new ObjectInputStream(new FileInputStream(path))) {
            return in.readObject();
        }
    }
}
