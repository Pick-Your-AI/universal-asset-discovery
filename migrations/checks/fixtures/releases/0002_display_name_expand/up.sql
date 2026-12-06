-- Expand: add display_name beside label while preserving old reader 1 and new reader 2.
ALTER TABLE user_data.device_labels ADD COLUMN display_name text;
UPDATE user_data.device_labels SET display_name = label WHERE display_name IS NULL;
ALTER TABLE user_data.device_labels ALTER COLUMN display_name SET NOT NULL;
