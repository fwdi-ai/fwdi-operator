//! Supply-chain guard: every external GitHub Action referenced under `.github/workflows`
//! must be pinned to an immutable 40-character hexadecimal commit SHA.

use std::fs;
use std::path::Path;

fn is_valid_sha_pin(reference: &str) -> bool {
    let Some((_, sha)) = reference.rsplit_once('@') else {
        return false;
    };
    sha.len() == 40
        && sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[test]
fn workflows_pin_external_actions_to_full_commit_sha() {
    let workflows_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".github")
        .join("workflows");
    let entries = fs::read_dir(&workflows_dir).expect("read .github/workflows directory");

    let mut checked_files = 0usize;
    let mut unpinned: Vec<String> = Vec::new();

    for entry in entries {
        let path = entry.expect("workflow dir entry").path();
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext != "yml" && ext != "yaml" {
            continue;
        }
        checked_files += 1;
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("<unknown>");
        let content = fs::read_to_string(&path).expect("read workflow yaml");
        for (idx, raw_line) in content.lines().enumerate() {
            let trimmed = raw_line.trim_start();
            let rest = trimmed
                .strip_prefix("- uses:")
                .or_else(|| trimmed.strip_prefix("uses:"));
            let Some(rhs) = rest else {
                continue;
            };
            let target = rhs
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            if target.is_empty() || target.starts_with("./") || target.starts_with("docker://") {
                continue;
            }
            if !is_valid_sha_pin(target) {
                unpinned.push(format!("{file_name}:{}: uses={target}", idx + 1));
            }
        }
    }

    assert!(checked_files > 0, "expected at least one workflow file");
    assert!(
        unpinned.is_empty(),
        "unpinned external GitHub Actions found:\n{}",
        unpinned.join("\n")
    );
}
