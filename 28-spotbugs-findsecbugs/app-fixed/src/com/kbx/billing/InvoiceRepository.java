package com.kbx.billing;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

/** Reads invoices from the billing database. */
public class InvoiceRepository {
    public static Connection connect(String url) throws SQLException {
        return DriverManager.getConnection(url, "billing", System.getenv("BILLING_DB_PASSWORD"));
    }

    public List<String> findByCustomer(Connection db, String customer) throws SQLException {
        List<String> out = new ArrayList<>();
        try (PreparedStatement st = db.prepareStatement("SELECT id, total FROM invoices WHERE customer = ?")) {
            st.setString(1, customer);
            try (ResultSet rs = st.executeQuery()) {
                while (rs.next()) {
                    out.add(rs.getString("id") + " " + rs.getString("total"));
                }
            }
        }
        return out;
    }
}
