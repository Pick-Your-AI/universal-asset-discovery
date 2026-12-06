-- Expand: add display_name beside label. Writers write both during the
-- reader window, so label stays complete and reader 1 keeps working.
ALTER TABLE user_data.device_labels ADD COLUMN display_name text;
UPDATE user_data.device_labels SET display_name = label WHERE display_name IS NULL;
ALTER TABLE user_data.device_labels ALTER COLUMN display_name SET NOT NULL;
