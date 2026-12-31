-- 0055_stack_prune.sql: declarative pruning (grund-docs
-- design/declarative-stacks.md §5). `prune` is what the release that last
-- deployed a stack said: true deletes the stack once it leaves its
-- destination's inventory, false keeps it. Owned stacks recorded before this
-- migration are pruned, as the artifact contract's default says.
ALTER TABLE grund_stack_owners ADD COLUMN prune BOOLEAN NOT NULL DEFAULT true;
