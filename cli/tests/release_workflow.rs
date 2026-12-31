use serde_yaml::Value;

#[test]
fn release_workflow_discovers_sbom_and_requires_azure_signing_opt_in()
-> Result<(), Box<dyn std::error::Error>> {
    let workflow: Value =
        serde_yaml::from_str(include_str!("../../.github/workflows/release.yml"))?;
    let jobs = workflow["jobs"].as_mapping().ok_or("missing jobs")?;
    for job in jobs.values() {
        if let Some(steps) = job["steps"].as_sequence() {
            for step in steps {
                if step["uses"]
                    .as_str()
                    .is_some_and(|action| action.starts_with("azure/artifact-signing-action@"))
                {
                    assert_eq!(
                        step["if"].as_str(),
                        Some("vars.ENABLE_AZURE_SIGNING == 'true'")
                    );
                }
            }
        }
    }

    let steps = workflow["jobs"]["publish"]["steps"]
        .as_sequence()
        .ok_or("missing publish steps")?;
    let sbom = steps
        .iter()
        .find(|step| step["name"].as_str() == Some("Generate CycloneDX SBOM"))
        .ok_or("missing SBOM step")?["run"]
        .as_str()
        .ok_or("missing SBOM script")?;
    assert!(sbom.contains("find . -maxdepth 3 -name '*.cdx.json' -print -quit"));
    assert!(sbom.contains("if [ -z \"$cdx_file\" ]"));
    assert!(sbom.contains("cp \"$cdx_file\" release-assets/deadbolt-sbom.cdx.json"));
    Ok(())
}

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
    let package = build_steps
        .iter()
        .find(|step| step["name"].as_str() == Some("Package release"))
        .ok_or("missing packaging step")?["run"]
        .as_str()
        .ok_or("missing packaging script")?;
    assert!(package.contains("VERSION=\"${GITHUB_REF_NAME#v}\""));
    assert!(package.contains("edition=community"));
    assert!(package.contains("archive=\"deadbolt-community-${VERSION}-${PLATFORM}\""));
    let platforms: Vec<_> = workflow["jobs"]["build"]["strategy"]["matrix"]["include"]
        .as_sequence()
        .ok_or("missing build matrix")?
        .iter()
        .filter_map(|entry| entry["platform"].as_str())
        .collect();
    assert_eq!(
        platforms,
        ["windows-x86_64", "linux-x86_64", "linux-aarch64"]
    );
    let publish = &workflow["jobs"]["publish"];
    assert_eq!(publish["permissions"]["id-token"].as_str(), Some("write"));
    let steps = publish["steps"]
        .as_sequence()
        .ok_or("missing publish steps")?;
    let positions: Vec<_> = [
        "Test release packaging and offline signatures",
        "Generate checksums and verify keyless signatures",
        "Upload archives to Cloudflare R2",
        "Register Console releases",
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
    let upload = steps[positions[2]]["run"]
        .as_str()
        .ok_or("missing upload script")?;
    for expected in [
        "version=\"${GITHUB_REF_NAME#v}\"",
        "slug=\"deadbolt-community-${version}-${platform}.${extension}\"",
        "R2_ENDPOINT_URL=\"${R2_ENDPOINT_URL%/}\"",
        "R2_ENDPOINT_URL=\"${R2_ENDPOINT_URL%/\"$R2_BUCKET_NAME\"}\"",
        "curl --fail-with-body -sS -X PUT",
        "--aws-sigv4 \"aws:amz:auto:s3\"",
        "--user \"${R2_ACCESS_KEY_ID}:${R2_SECRET_ACCESS_KEY}\"",
        "--upload-file \"$artifact\"",
        "${R2_ENDPOINT_URL}/${R2_BUCKET_NAME}/${artifact##*/}",
        "linux-x86_64 linux-aarch64 windows-x86_64",
        "R2_BUCKET_NAME",
    ] {
        assert!(upload.contains(expected), "missing {expected}");
    }
    assert!(!upload.contains("aws s3 cp"));
    let register = steps[positions[3]]["run"]
        .as_str()
        .ok_or("missing registration script")?;
    for expected in [
        "version=\"${GITHUB_REF_NAME#v}\"",
        "linux-x86_64 linux-aarch64 windows-x86_64",
        "slug=\"deadbolt-community-${version}-${platform}.${extension}\"",
        "--arg edition community",
        "--arg version \"$version\"",
        "--arg object_key \"$slug\"",
        "--arg signature \"${slug}.sig\"",
        "--arg certificate \"${slug}.pem\"",
        "--arg bundle \"${slug}.sigstore.json\"",
        ".edition == \"community\"",
        "artifact_slug: $slug",
        "sha256: $sha256",
        "sha384: $sha384",
        "signature_metadata:",
        "sha256sum \"$artifact\"",
        "sha384sum \"$artifact\"",
        "--fail-with-body",
        ".signature_metadata.bundle == $bundle",
    ] {
        assert!(register.contains(expected), "missing {expected}");
    }
    assert!(steps[positions[4]]["with"]["files"].is_null());
    let sync_steps = workflow["jobs"]["sync-compliance"]["steps"]
        .as_sequence()
        .ok_or("missing compliance steps")?;
    let sync = sync_steps
        .iter()
        .find_map(|step| step["run"].as_str())
        .ok_or("missing compliance script")?;
    assert!(sync.contains("s3://${R2_BUCKET_NAME}/SHA256SUMS.txt"));
    assert!(sync.contains("R2_ENDPOINT_URL=\"${R2_ENDPOINT_URL%/\"$R2_BUCKET_NAME\"}\""));
    assert!(!sync.contains("gh release download"));
    Ok(())
}
