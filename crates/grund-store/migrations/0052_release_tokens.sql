-- 0052_release_tokens.sql: the `release` token scope (grund-docs
-- design/declarative-stacks.md §2). An organisation-bound token an owner or
-- admin makes for a Forest destination: it previews, deploys and reads the
-- organisation's stacks and nothing else. Existing tokens keep their scope.
ALTER TABLE grund_api_tokens DROP CONSTRAINT grund_api_tokens_scope_check;
ALTER TABLE grund_api_tokens ADD CONSTRAINT grund_api_tokens_scope_check
    CHECK (scope IN ('deploy', 'full', 'release'));
