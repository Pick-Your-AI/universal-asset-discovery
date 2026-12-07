-- Contract: reader 1 is retired, so legacy label column can be removed safely.
ALTER TABLE user_data.device_labels DROP COLUMN label;
