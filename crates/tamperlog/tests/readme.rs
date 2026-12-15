//! README.md must show exactly the marked code of each example.

fn readme_block(example: &str) -> String {
    let src = std::fs::read_to_string(format!("{}/examples/{example}", env!("CARGO_MANIFEST_DIR")))
        .unwrap();
    let mut regions = Vec::new();
    let mut current: Option<Vec<&str>> = None;
    for line in src.lines() {
        match line.trim() {
            "// readme-begin" => current = Some(Vec::new()),
            "// readme-end" => regions.push(dedent(&current.take().unwrap())),
            _ => {
                if let Some(c) = current.as_mut() {
                    c.push(line);
                }
            }
        }
    }
    assert!(!regions.is_empty(), "{example} has no readme markers");
    format!("```rust\n{}\n```", regions.join("\n\n"))
}

fn dedent(lines: &[&str]) -> String {
    let indent = lines
        .iter()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.len() - l.trim_start().len())
        .min()
        .unwrap_or(0);
    lines
        .iter()
        .map(|l| l.get(indent..).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn readme_examples_match_example_files() {
    let readme =
        // The repository README, or its copy at the root of the published package.
        ["../../README.md", "README.md"]
            .iter()
            .find_map(|p| std::fs::read_to_string(format!("{}/{p}", env!("CARGO_MANIFEST_DIR"))).ok())
            .expect("README.md");
    for ex in ["quickstart.rs", "postgres.rs"] {
        let want = readme_block(ex);
        assert!(
            readme.contains(&want),
            "README differs from examples/{ex}; expected:\n{want}"
        );
    }
}
