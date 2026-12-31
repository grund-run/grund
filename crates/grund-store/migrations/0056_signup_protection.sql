-- Sign-up protection (grund-docs design/signup-protection.md).

-- Server-wide daily caps and the per-address sign-up mail cooldown are
-- counted like the other limits.
ALTER TABLE grund_throttle DROP CONSTRAINT grund_throttle_scope_check;
ALTER TABLE grund_throttle ADD CONSTRAINT grund_throttle_scope_check CHECK (scope IN (
    'login_failure', 'login_address', 'mail_email', 'mail_address', 'enroll_address',
    'signup_day', 'signup_mail_day', 'signup_mail_email'));

-- The operator hears when a daily cap first refuses.
ALTER TABLE grund_notifications DROP CONSTRAINT grund_notifications_kind_check;
ALTER TABLE grund_notifications ADD CONSTRAINT grund_notifications_kind_check CHECK (kind IN (
    'invitation.received', 'release.failed', 'release.rolled_back',
    'machine.out_of_service', 'machine.disconnected',
    'domain.certificate_issued', 'domain.certificate_failing',
    'hosted_machine.ready', 'hosted_machine.failed',
    'operator.host_unreachable', 'operator.migration_timeout',
    'operator.migration_failed', 'operator.lease_failed',
    'operator.signup_cap_reached'));

-- When the automatic removal of unconfirmed sign-ups first ran. It removes
-- only sign-ups registered since; older ones go only through the operator's
-- `grund account-admin prune`.
CREATE TABLE grund_unconfirmed_cleanup (
    singleton    BOOLEAN     PRIMARY KEY DEFAULT true CHECK (singleton),
    active_since TIMESTAMPTZ NOT NULL
);
