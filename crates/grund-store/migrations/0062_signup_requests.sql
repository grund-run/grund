-- These addresses may request access before there is an account. Do not
-- copy existing registrations or legacy account approvals into this list.
CREATE TABLE grund_signup_requests (
    email_normalized TEXT COLLATE "C" PRIMARY KEY,
    request_id UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    requested_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    accepted_at TIMESTAMPTZ,
    accepted_by UUID
);

CREATE INDEX grund_signup_requests_pending_idx
    ON grund_signup_requests (requested_at, request_id) WHERE accepted_at IS NULL;
