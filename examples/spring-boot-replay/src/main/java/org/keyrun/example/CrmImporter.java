package org.keyrun.example;

import java.util.List;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

@Component
class CrmImporter {
    private final JdbcTemplate database;

    CrmImporter(JdbcTemplate database) {
        this.database = database;
        database.execute("""
                CREATE TABLE contacts (sync_key VARCHAR(64) PRIMARY KEY,
                    account_id INT NOT NULL, contact_id INT NOT NULL, phone VARCHAR(32))
                """);
    }

    void sync(List<ReplayApplication.Contact> contacts) {
        for (var contact : contacts) {
            var id = contact.identity();
            String phone = contact.phone().value();
            database.update("MERGE INTO contacts (sync_key, account_id, contact_id, phone) KEY (sync_key) VALUES (?, ?, ?, ?)",
                    identityKey(id, phone), id.account(), id.contact(), phone);
        }
    }

    private String identityKey(ReplayApplication.Identity id, String phone) {
        return phone == null || phone.isEmpty() ? id.account() + ":" + id.contact() : phone;
    }

    List<ReplayApplication.Identity> storedIdentities() {
        return database.query("SELECT account_id, contact_id FROM contacts ORDER BY account_id, contact_id",
                (row, index) -> new ReplayApplication.Identity(row.getInt(1), row.getInt(2)));
    }
}
