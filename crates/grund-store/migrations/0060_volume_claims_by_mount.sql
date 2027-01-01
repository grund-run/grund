-- One claimed volume per app and mount; a released volume keeps its last
-- consumer and mount without blocking the next claim of that mount.
DROP INDEX grund_volumes_app_live_name_idx;
CREATE UNIQUE INDEX grund_volumes_app_live_name_idx ON grund_volumes (app_id, name)
    WHERE status <> 'deleted' AND claim_state = 'claimed';
