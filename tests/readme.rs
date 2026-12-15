//! README.md must show exactly the code of examples/quickstart.rs.

#[test]
fn readme_example_matches_quickstart() {
    let root = env!("CARGO_MANIFEST_DIR");
    let ex = std::fs::read_to_string(format!("{root}/examples/quickstart.rs")).unwrap();
    let readme = std::fs::read_to_string(format!("{root}/README.md")).unwrap();
    let (head, rest) = ex.split_once("#[rustfmt::skip]\n").unwrap();
    let preamble: Vec<&str> = head.lines().filter(|l| !l.starts_with("//!")).collect();
    let preamble = preamble.join("\n");
    let body = rest.split_once('\n').unwrap().1;
    let body = body
        .split_once("    // README example ends here.")
        .unwrap()
        .0;
    let body: Vec<&str> = body
        .lines()
        .map(|l| l.strip_prefix("    ").unwrap_or(l))
        .collect();
    let want = format!("```rust\n{}\n\n{}\n```", preamble.trim(), body.join("\n"));
    assert!(
        readme.contains(&want),
        "README example differs from quickstart.rs:\n{want}"
    );
    assert_eq!(
        want.lines().count() - 2,
        15,
        "README example should be 15 lines:\n{want}"
    );
}
