CREATE TABLE IF NOT EXISTS user_data.archive_0003_device_labels_label
    (device_id uuid NOT NULL, tenant_id uuid NOT NULL, label text NOT NULL, archived_at timestamptz NOT NULL);
INSERT INTO user_data.archive_0003_device_labels_label
    SELECT device_id, tenant_id, label, now() FROM user_data.device_labels;
