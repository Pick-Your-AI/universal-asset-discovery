-- Rollback expand step: safe while writers maintain label.
ALTER TABLE user_data.device_labels DROP COLUMN display_name;
