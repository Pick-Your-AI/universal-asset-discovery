-- Archive device labels before dropping baseline fixture tables.
CREATE TABLE IF NOT EXISTS user_data.archive_0001_device_labels AS
SELECT device_id, tenant_id, label, now() AS archived_at
FROM user_data.device_labels;
