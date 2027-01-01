use serde_yaml::Value;

#[test]
fn release_workflow_locks_builds_and_verifies_before_publication()
-> Result<(), Box<dyn std::error::Error>> {
    let source = include_str!("../../.github/workflows/release.yml");
    let workflow: Value = serde_yaml::from_str(source)?;
    let build_steps = workflow["jobs"]["build"]["steps"]
        .as_sequence()
        .ok_or("missing build steps")?;
    let mut cargo_commands = 0;
    for step in build_steps {
        if let Some(script) = step["run"].as_str() {
            for line in script.lines().map(str::trim) {
                if line.starts_with("cargo build ") || line.starts_with("cargo package ") {
                    cargo_commands += 1;
                    assert!(line.split_whitespace().any(|part| part == "--locked"));
                }
            }
        }
    }
    assert!(cargo_commands > 0);
    assert!(source.contains("SOURCE_DATE_EPOCH=$(git show -s --format=%ct"));
    let publish = &workflow["jobs"]["publish"];
    assert_eq!(publish["permissions"]["id-token"].as_str(), Some("write"));
    let steps = publish["steps"]
        .as_sequence()
        .ok_or("missing publish steps")?;
    let positions: Vec<_> = [
        "Test release packaging and offline signatures",
        "Generate checksums and verify keyless signatures",
        "Upload archives to Cloudflare R2",
        "Publish GitHub Release",
    ]
    .iter()
    .map(|name| {
        steps
            .iter()
            .position(|step| step["name"].as_str() == Some(name))
            .ok_or("missing release step")
    })
    .collect::<Result<_, _>>()?;
    assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));
    let script = steps[positions[1]]["run"]
        .as_str()
        .ok_or("missing signing script")?;
    for expected in [
        "release_assets.py checksums",
        "release_assets.py verify",
        "cosign sign-blob --yes",
        "--output-signature",
        "--output-certificate",
        "--bundle",
        "cosign verify-blob",
        "--certificate-identity-regexp",
        "--certificate-oidc-issuer \"https://token.actions.githubusercontent.com\"",
    ] {
        assert!(script.contains(expected), "missing {expected}");
    }
    Ok(())
}
