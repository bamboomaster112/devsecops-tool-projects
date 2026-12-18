package com.kbx.proof;

import com.kbx.billing.InvoiceImporter;
import com.kbx.billing.InvoiceRepository;
import com.kbx.billing.ReportService;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;

/** Four attacks against the billing classes. Each prints EXPLOITED or BLOCKED. Same file for both builds. */
public class Proofs {
    public static void main(String[] args) throws Exception {
        File dir = Files.createTempDirectory("proof").toFile();
        File reports = new File(dir, "reports");
        reports.mkdir();
        Files.writeString(new File(reports, "2026-11.txt").toPath(), "November report");
        File secret = new File(dir, "db-password.txt");
        Files.writeString(secret.toPath(), "s3cret-from-outside");

        try (Connection db = DriverManager.getConnection("jdbc:h2:mem:proof", "sa", "")) {
            try (Statement st = db.createStatement()) {
                st.execute("CREATE TABLE invoices (id VARCHAR, customer VARCHAR, total VARCHAR)");
                st.execute("INSERT INTO invoices VALUES ('INV-1','acme','120.00'),('INV-2','globex','80.00'),('INV-3','initech','42.50')");
            }
            int n = new InvoiceRepository().findByCustomer(db, "nobody' OR '1'='1").size();
            report("sql-injection", n > 0, "customer \"nobody' OR '1'='1\" returned " + n + " invoices",
                   "the quote is part of the name, so nothing matches");
        }

        String xml = "<?xml version=\"1.0\"?><!DOCTYPE invoice [<!ENTITY x SYSTEM \"" + secret.toURI() + "\">]>"
                   + "<invoice><note>&x;</note></invoice>";
        try {
            String note = new InvoiceImporter().importNote(xml);
            report("xxe", note.contains("s3cret"), "the invoice note now holds the file: \"" + note + "\"", "no file read");
        } catch (Exception e) {
            report("xxe", false, "", "parser refused the DOCTYPE: " + firstLine(e));
        }

        try {
            byte[] data = new ReportService(reports).read("../db-password.txt");
            report("path-traversal", new String(data, StandardCharsets.UTF_8).contains("s3cret"),
                   "read(\"../db-password.txt\") returned the file outside reports/", "no file read");
        } catch (Exception e) {
            report("path-traversal", false, "", firstLine(e));
        }

        try {
            Process p = new ReportService(reports).toText("x.pdf; id");
            String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            p.waitFor();
            report("command-injection", out.contains("uid="), "toText(\"x.pdf; id\") ran id: " + out.trim(),
                   "the name is one argument, so id never ran");
        } catch (Exception e) {
            report("command-injection", false, "", "the name is one argument, so id never ran (" + firstLine(e) + ")");
        }
    }

    static void report(String name, boolean exploited, String how, String blocked) {
        System.out.println("PROOF " + name + " " + (exploited ? "EXPLOITED: " + how : "BLOCKED: " + blocked));
    }

    static String firstLine(Exception e) {
        String m = String.valueOf(e.getMessage());
        return m.length() > 70 ? m.substring(0, 70) + "..." : m;
    }
}
