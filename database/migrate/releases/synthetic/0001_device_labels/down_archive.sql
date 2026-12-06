CREATE TABLE IF NOT EXISTS user_data.archive_0001_device_labels
    (device_id uuid, tenant_id uuid, label text, archived_at timestamptz NOT NULL);
INSERT INTO user_data.archive_0001_device_labels
    SELECT device_id, tenant_id, label, now() FROM user_data.device_labels;
