CREATE TABLE user_data.device_labels (
    device_id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL,
    label text NOT NULL
);
ALTER TABLE user_data.device_labels ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_data.device_labels FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON user_data.device_labels
    USING (tenant_id = NULLIF(current_setting('uad.tenant_id', true), '')::uuid);
GRANT SELECT ON user_data.device_labels TO uad_app_reader;
