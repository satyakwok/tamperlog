<!-- llms: Key epochs, making and loading keys, where keys live, rotation and the minimum epoch. -->

# Keys and rotation

Every row stores a `key_epoch`.

- Epoch 1 and up: the hash is HMAC-SHA256 under that epoch's key. Only a key holder can make a valid row.
- Epoch 0: plain SHA-256. Anyone can recompute it. It exists for chains written before keys, and nothing else.

An empty `KeyRing` writes epoch 0. Always give it a key.

## Make and load a key

```sh
openssl rand -hex 32    # 32 bytes is the minimum
export AUDIT_KEYS="1:<the 64 hex chars>"
```

```rust
use tamperlog::KeyRing;

fn main() -> Result<(), tamperlog::Error> {
    let keys = KeyRing::parse(&std::env::var("AUDIT_KEYS").unwrap_or_default())?;
    assert!(keys.current_epoch() >= 1, "AUDIT_KEYS has no key");
    println!("{keys:?}"); // prints the epochs; key bytes show as REDACTED
    Ok(())
}
```

`KeyRing` redacts keys in `Debug` and wipes key bytes when dropped.
Load keys from the environment or a secret manager. Never log the `AUDIT_KEYS` string itself.

## Where the key lives

Keep keys off the database host.
Whoever holds the key and write access to the database can rewrite history and produce a valid chain.
A key in an application server's secret store, with the database on another host, means the database administrator alone cannot.

## Rotate

Add a higher epoch and keep the old one:

```sh
export AUDIT_KEYS="1:<old hex>,2:<new hex>"
```

New rows use the highest epoch. Old rows keep verifying with their own key.

```rust
use tamperlog::{Action, Actor, Chain, ChainId, EventType, KeyRing, Verdict};

fn main() -> Result<(), tamperlog::Error> {
    let old = vec![7; 32]; // in production: from AUDIT_KEYS
    let new = vec![9; 32];
    let mut chain = Chain::new(ChainId::new("billing")?, KeyRing::new().with_key(1, old)?);
    let event = |chain: &Chain| {
        chain.event(EventType::new("invoice.paid")?)
            .actor(Actor::new("user:7")?)
            .action(Action::new("pay")?)
            .build()
    };
    let e = event(&chain)?;
    chain.append(&e)?; // epoch 1
    chain.rotate_key(2, new)?;
    let e = event(&chain)?;
    let row = chain.append(&e)?; // epoch 2
    assert_eq!(row.key_epoch(), 2);
    assert!(matches!(chain.verify(), Verdict::Ok { checked: 2, .. }));
    Ok(())
}
```

- Never reuse an epoch number for a different key: rows under that epoch would stop verifying.
- Never drop an epoch that rows still use. Verification of those rows returns `KeyEpochUnknown`.
- Epochs only go up within a chain. A row with a lower epoch than the row before it is `Broken` with `epoch_regression`.

## Minimum epoch

A verifier with keys rejects epoch-0 rows by default (`min_epoch` 1): an attacker without the key cannot pass off unkeyed rewrites.
For a legacy chain that starts with epoch-0 rows, set `min_epoch(0)` on the `Verifier` or the `PgStoreBuilder`, or `--min-epoch 0` on the CLI, and only for that chain.
