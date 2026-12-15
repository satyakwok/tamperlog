<!-- llms: Short answers on scope, administrators, epochs, deleting rows, chains and speed. -->

# FAQ

**Is this a blockchain?**
No. It is one hash chain per audit stream, in your database, with a key. No consensus, no tokens, no network.

**Why not pgaudit or audit triggers?**
They record what happened. They cannot show that the record was not changed later. Use them alongside tamperlog if you want both.

**Can a database administrator change the log?**
They can change rows, but verification names the first changed row. They can delete the newest rows, and anchors catch that up to the last anchor. With the key as well, they can rewrite everything, which is why the key stays off the database host.

**Why does verification fail with `epoch_below_minimum`?**
The chain has unkeyed (epoch 0) rows and you gave keys. If it is a legacy chain, set `min_epoch(0)` or `--min-epoch 0` for that chain. Otherwise someone wrote rows without the key.

**What does `KeyEpochUnknown` mean?**
A row was written with a key epoch you did not pass. Add that key. It is not evidence of tampering by itself, and the CLI exits with 2, not 1.

**Can I delete old rows?**
Not from a chain: removing the oldest rows shows up as `seq_gap`. Export the chain, verify the export, keep it, and start a new chain id.

**How many chains should I have?**
One per stream that has its own order: per tenant, per account or per service. Appends to one chain are serialized; different chains do not wait for each other.

**How fast is it?**
About 130 single appends per second per chain (commit latency), about 24,000 rows per second with `append_batch`, about 100,000 rows per second to verify from Postgres.

**Does it work without Postgres?**
Yes. `Chain` keeps rows in memory, and `Record::to_json` / `Record::from_json` work with any storage. See [Custom storage](custom-storage.md).

**Can other languages verify a chain?**
Yes. The [specification](spec.md) defines every byte. `tools/verify.py` implements it in Python with only the standard library, and test vectors come with the repository.

**Is this the "tamperlog" package on PyPI?**
No. This project is not related to the PyPI package "tamperlog", which belongs to someone else. The Python bindings here are named `tamperlog-py`.

**Is the format stable?**
The hash format, the export and anchors files, the CLI exit codes and `--json` output are covered by semver. See [Stability](stability.md).
