-- Sign-up requests (grund-docs design/signup-protection.md §8). While
-- GRUND_SIGNUP_MODE=approval, a sign-up waits for an admin: the account's
-- read model records when it asked and when, and by whom, it was accepted.
ALTER TABLE grund_accounts
    ADD COLUMN approval_requested_at TIMESTAMPTZ,
    ADD COLUMN approved_at           TIMESTAMPTZ,
    ADD COLUMN approved_by           UUID;

-- The admins' list of waiting requests, oldest first.
CREATE INDEX grund_accounts_awaiting_approval_idx ON grund_accounts (approval_requested_at, account_id)
    WHERE approval_requested_at IS NOT NULL AND approved_at IS NULL;

-- Accepting a request queues its verification mail; the drain mints the
-- link, as it does for a reset.
ALTER TABLE grund_outbox DROP CONSTRAINT grund_outbox_kind_check;
ALTER TABLE grund_outbox ADD CONSTRAINT grund_outbox_kind_check CHECK (kind IN (
    'mail.verify_email', 'mail.password_reset', 'mail.signup_existing',
    'auth.password_reset_requested', 'auth.signup_accepted', 'insights.account',
    'mail.invitation', 'mail.ownership_changed',
    'billing.organisation', 'billing.machine_count', 'billing.machine_change'));

-- Admins hear of new requests, at most once an hour.
ALTER TABLE grund_notifications DROP CONSTRAINT grund_notifications_kind_check;
ALTER TABLE grund_notifications ADD CONSTRAINT grund_notifications_kind_check CHECK (kind IN (
    'invitation.received', 'release.failed', 'release.rolled_back',
    'machine.out_of_service', 'machine.disconnected',
    'domain.certificate_issued', 'domain.certificate_failing',
    'hosted_machine.ready', 'hosted_machine.failed',
    'operator.host_unreachable', 'operator.migration_timeout',
    'operator.migration_failed', 'operator.lease_failed',
    'operator.signup_cap_reached', 'operator.signup_requested'));
