-- Restore legacy label column from the contract archive.
ALTER TABLE user_data.device_labels ADD COLUMN label text;
UPDATE user_data.device_labels AS dl
SET label = COALESCE(
    (SELECT a.label
     FROM user_data.archive_0003_device_labels_label AS a
     WHERE a.device_id = dl.device_id
     ORDER BY a.archived_at DESC
     LIMIT 1),
    dl.display_name
)
WHERE dl.label IS NULL;
ALTER TABLE user_data.device_labels ALTER COLUMN label SET NOT NULL;
