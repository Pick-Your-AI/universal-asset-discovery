-- Restore label from the newest archive row; rows written after the contract
-- take display_name. Not destructive: nothing is dropped.
ALTER TABLE user_data.device_labels ADD COLUMN label text;
UPDATE user_data.device_labels AS d SET label = a.label
  FROM (SELECT DISTINCT ON (device_id) device_id, label FROM user_data.archive_0003_device_labels_label
        ORDER BY device_id, archived_at DESC) AS a
 WHERE a.device_id = d.device_id;
UPDATE user_data.device_labels SET label = display_name WHERE label IS NULL;
ALTER TABLE user_data.device_labels ALTER COLUMN label SET NOT NULL;
