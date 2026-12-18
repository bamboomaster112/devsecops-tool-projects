package com.kbx.billing;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

/** Reads invoices from the billing database. */
public class InvoiceRepository {
    public static Connection connect(String url) throws SQLException {
        return DriverManager.getConnection(url, "billing", "Billing#2024");
    }

    public List<String> findByCustomer(Connection db, String customer) throws SQLException {
        Statement st = db.createStatement();
        ResultSet rs = st.executeQuery("SELECT id, total FROM invoices WHERE customer = '" + customer + "'");
        List<String> out = new ArrayList<>();
        while (rs.next()) {
            out.add(rs.getString("id") + " " + rs.getString("total"));
        }
        return out;
    }
}
