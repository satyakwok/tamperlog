<!-- llms: Cases a hash chain cannot detect, and the mitigation for each. -->

# What it does not detect

A hash chain proves that the rows you have were not changed after they were written, as long as the key and the anchors are safe.
These cases are outside that.

| Case | Why | Mitigation |
|---|---|---|
| Rows deleted from the end, no anchor past them | A shorter chain is still a valid chain | Anchor often, to storage the database owner cannot rewrite |
| Full rewrite by someone holding the key | They can produce a new valid chain | Keep keys off the database host; keep earlier anchors out of reach |
| Rewrite of a legacy unkeyed (epoch 0) chain | Anyone can recompute SHA-256 | Use keyed epochs; keyed verifiers reject epoch 0 by default |
| Rows before a checkpoint you resume from | `resume_from` trusts the checkpoint you give it | Keep checkpoints where the database owner cannot change them |
| Events that were never written | A log only proves what it contains | Emit events from every code path that changes data, in the same transaction ([Transactions](transactions.md)) |
| A whole chain deleted | Nothing is left to verify | Verify every chain named in your anchors, not only the ones you find in the database |
| A false event written by your own application | The chain records what it was given | Authenticate and authorize before appending; record the actor |
| When an event really happened | `event_time` is what the writer said | Compare with `inserted_at` in Postgres, or anchor times |

The CLI fails with `no_anchor_for_chain` when an anchors file has nothing for the chain, which catches a swapped or emptied export.
