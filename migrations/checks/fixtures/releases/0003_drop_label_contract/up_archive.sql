-- Archive label values before dropping the legacy column.
CREATE TABLE IF NOT EXISTS user_data.archive_0003_device_labels_label AS
SELECT device_id, tenant_id, label, now() AS archived_at
FROM user_data.device_labels;
