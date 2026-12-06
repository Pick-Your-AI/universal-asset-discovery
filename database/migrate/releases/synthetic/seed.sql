-- Populated synthetic snapshot for dry runs and upgrade tests (after 0001).
INSERT INTO user_data.device_labels (device_id, tenant_id, label) VALUES
    ('15941709-aeca-49bd-bad5-7bda6f21a620', '00000000-0000-4000-8000-00000000000a', 'Example CPU A'),
    ('00000000-0000-4000-8000-000000000d02', '00000000-0000-4000-8000-00000000000a', 'Example CPU B'),
    ('00000000-0000-4000-8000-000000000d03', '00000000-0000-4000-8000-00000000000b', 'Example GPU C');
