SELECT CONCAT('UPDATE `', table_name, '` SET `', column_name, '` = DATE_ADD(`', column_name, '`, INTERVAL 8 HOUR) WHERE `', column_name, '` IS NOT NULL;')
FROM information_schema.columns
WHERE table_schema = 'log_audit' AND data_type IN ('datetime','timestamp')
ORDER BY table_name, column_name;
