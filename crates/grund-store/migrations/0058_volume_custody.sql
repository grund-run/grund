-- 0058_volume_custody.sql: the app ID Fleet and the hosted backend know a
-- volume by (grund-docs design/volumes.md §6.2). It is the creating app's
-- ID and never changes, while app_id follows the volume's consumer. A row
-- inserted without one (fixtures, older writers) takes its app_id.
ALTER TABLE grund_volumes ADD COLUMN custody_app_id UUID;
UPDATE grund_volumes SET custody_app_id = app_id;
ALTER TABLE grund_volumes ALTER COLUMN custody_app_id SET NOT NULL;
CREATE FUNCTION grund_volumes_custody() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.custody_app_id := COALESCE(NEW.custody_app_id, NEW.app_id);
    RETURN NEW;
END $$;
CREATE TRIGGER grund_volumes_custody BEFORE INSERT ON grund_volumes
    FOR EACH ROW EXECUTE FUNCTION grund_volumes_custody();
CREATE FUNCTION grund_volumes_custody_fixed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.custody_app_id IS DISTINCT FROM OLD.custody_app_id THEN
        RAISE EXCEPTION 'a volume''s custody app never changes';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER grund_volumes_custody_fixed BEFORE UPDATE OF custody_app_id ON grund_volumes
    FOR EACH ROW EXECUTE FUNCTION grund_volumes_custody_fixed();
