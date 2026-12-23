package org.keyrun.example;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import static org.junit.jupiter.api.Assertions.assertEquals;

class CrmIdentityHoldoutsTest {
    @Test
    void sameExternalContactIdStaysDistinctAcrossAccounts() {
        var database = database("tenant-scope");
        var importer = new CrmImporter(database);
        var first = new ReplayApplication.Identity(1, 101);
        var second = new ReplayApplication.Identity(2, 101);
        var contacts = List.of(contact(first, 1), contact(second, 1));
        for (int sync = 0; sync < 2; sync++) {
            importer.sync(contacts);
            assertEquals(List.of(first, second), importer.storedIdentities());
        }
    }

    @Test
    void phoneChangeUpdatesTheExistingContactAndLeavesOtherAccountsUntouched() {
        var database = database("phone-update");
        var importer = new CrmImporter(database);
        var updated = new ReplayApplication.Identity(1, 101);
        var unchanged = new ReplayApplication.Identity(2, 101);
        importer.sync(List.of(contact(updated, 1), contact(unchanged, 2)));
        assertEquals(List.of(updated, unchanged), importer.storedIdentities());
        importer.sync(List.of(contact(updated, 3), contact(unchanged, 2)));
        assertEquals(List.of(updated, unchanged), importer.storedIdentities());
        assertEquals("+1 202-555-0103", storedPhone(database, updated));
        assertEquals("+1 202-555-0102", storedPhone(database, unchanged));
    }

    private static JdbcTemplate database(String name) {
        return new JdbcTemplate(new DriverManagerDataSource("jdbc:h2:mem:" + name + ";DB_CLOSE_DELAY=-1"));
    }

    private static ReplayApplication.Contact contact(ReplayApplication.Identity identity, int suffix) {
        return new ReplayApplication.Contact(identity, new ReplayApplication.Phone("value", suffix));
    }

    private static String storedPhone(JdbcTemplate database, ReplayApplication.Identity identity) {
        return database.queryForObject("SELECT phone FROM contacts WHERE account_id = ? AND contact_id = ?",
                String.class, identity.account(), identity.contact());
    }
}
