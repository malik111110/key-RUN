# Synthetic CRM sync

Generated case. Account 1 contains four fictional contacts across two generated pages. Contacts 101 and 103 have the same synthetic phone. A phone-keyed importer overwrites contact 101 during the first sync. The expected result is one row per account and contact ID after each of two syncs.

From the Keyrun repository root, run `keyrun inspect examples/crm-sync` to check the case and `keyrun demo crm-sync` to compare importer behaviors. The demo uses bundled in-memory importers. Its pages and failure signature describe a generated scenario. A project integration and an independent test runner are separate steps.
