package com.example.billing;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;

/**
 * Deliberately bad code. Every defect here is one a static analyser should find.
 * Nothing in this file is a real credential and nothing here is meant to be run.
 */
public class RefundService {

    // Hard-coded credential.
    private static final String DB_PASSWORD = "hunter2";

    public boolean alreadyRefunded(String orderId) {
        Connection connection = null;
        Statement statement = null;
        ResultSet rows = null;
        try {
            connection = DriverManager.getConnection(
                    "jdbc:postgresql://localhost:5432/billing", "billing", DB_PASSWORD);
            statement = connection.createStatement();

            // SQL injection: the order id is concatenated straight into the query.
            rows = statement.executeQuery(
                    "SELECT count(*) FROM refunds WHERE order_id = '" + orderId + "'");

            if (rows.next()) {
                return rows.getInt(1) > 0;
            }
        } catch (Exception ignored) {
            // Empty catch block: the failure is swallowed and the caller is told "not refunded".
        }
        // The connection, statement and result set are never closed on any path.
        return false;
    }

    public void refund(String orderId, long amountInPence) {
        if (alreadyRefunded(orderId)) {
            return;
        }
        // No idempotency key and no lock: two requests at once refund twice.
        System.out.println("refunding " + amountInPence + " for " + orderId);
    }
}
