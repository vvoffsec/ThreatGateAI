-- PostgreSQL initialization for local development
-- Creates the application DB role with restricted permissions

-- Create app role (idempotent)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'threatgateai_app') THEN
        CREATE ROLE threatgateai_app LOGIN PASSWORD 'threatgateai_app_dev';
    END IF;
END
$$;

-- Grant connect on database
GRANT CONNECT ON DATABASE threatgateai TO threatgateai_app;

-- In production, after running Alembic migrations:
-- GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO threatgateai_app;
-- REVOKE UPDATE, DELETE ON audit_logs FROM threatgateai_app;
-- GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO threatgateai_app;
