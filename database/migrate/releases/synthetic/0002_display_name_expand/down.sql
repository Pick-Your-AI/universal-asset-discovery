-- Not destructive while writers write both columns: label still holds every value.
ALTER TABLE user_data.device_labels DROP COLUMN display_name;
