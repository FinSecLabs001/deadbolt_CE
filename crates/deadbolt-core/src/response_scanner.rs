use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponsePolicyAction {
    #[default]
    RedactAndForward,
    FailClosedBlock,
    Shadow,
}

#[derive(Clone, Debug)]
pub struct ResponseScanner {
    enabled: bool,
    action: ResponsePolicyAction,
    shadow_mode: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ResponseScanResult {
    pub payload: Vec<u8>,
    pub response_redactions_count: u64,
    pub redacted_categories: Vec<String>,
    pub injection_markers_stripped: u64,
    pub blocked: bool,
}

impl Default for ResponseScanner {
    fn default() -> Self {
        Self {
            enabled: true,
            action: ResponsePolicyAction::RedactAndForward,
            shadow_mode: false,
        }
    }
}

impl ResponseScanner {
    pub fn new(enabled: bool, action: ResponsePolicyAction) -> Self {
        Self {
            enabled,
            action,
            shadow_mode: action == ResponsePolicyAction::Shadow,
        }
    }

    pub fn with_shadow_mode(mut self, shadow_mode: bool) -> Self {
        self.shadow_mode = shadow_mode;
        self
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn action(&self) -> ResponsePolicyAction {
        if self.shadow_mode {
            ResponsePolicyAction::Shadow
        } else {
            self.action
        }
    }

    pub fn inspect(&self, payload: &[u8]) -> ResponseScanResult {
        if !self.enabled {
            return ResponseScanResult {
                payload: payload.to_vec(),
                ..ResponseScanResult::default()
            };
        }

        let mut redacted_categories = Vec::new();
        let mut redactions = 0u64;
        let mut text = String::from_utf8_lossy(payload).into_owned();

        for (prefixes, category, replacement) in [
            (&["sk-"][..], "OPENAI_API_KEY", "[REDACTED:OPENAI_API_KEY]"),
            (
                &["AKIA", "ASIA"][..],
                "AWS_ACCESS_KEY_ID",
                "[REDACTED:AWS_ACCESS_KEY_ID]",
            ),
            (
                &["ghp_", "gho_", "ghs_"][..],
                "GITHUB_TOKEN",
                "[REDACTED:GITHUB_TOKEN]",
            ),
            (
                &["xoxb-", "xoxp-"][..],
                "SLACK_TOKEN",
                "[REDACTED:SLACK_TOKEN]",
            ),
        ] {
            let (next, count) = redact_prefixed_tokens(&text, prefixes, replacement);
            text = next;
            redactions += count;
            if count > 0 {
                push_unique(&mut redacted_categories, category);
            }
        }

        let (next, count) = redact_bearer_and_jwt(&text);
        text = next;
        redactions += count;
        if count > 0 {
            push_unique(&mut redacted_categories, "BEARER_OR_JWT");
        }

        let (next, count) = redact_pem_blocks(&text);
        text = next;
        redactions += count;
        if count > 0 {
            push_unique(&mut redacted_categories, "PRIVATE_KEY");
        }

        let (next, count) = redact_database_uris(&text);
        text = next;
        redactions += count;
        if count > 0 {
            push_unique(&mut redacted_categories, "DATABASE_URI");
        }

        let mut markers = 0u64;
        let original = text;
        text = String::new();
        for ch in original.chars() {
            if is_hidden_unicode(ch) {
                markers += 1;
            } else {
                text.push(ch);
            }
        }

        for (needle, category) in [
            ("<SYSTEM>", "PROMPT_INJECTION_TAG"),
            ("</SYSTEM>", "PROMPT_INJECTION_TAG"),
            ("<|im_start|>", "PROMPT_INJECTION_TAG"),
            ("<|im_end|>", "PROMPT_INJECTION_TAG"),
            ("[INST]", "PROMPT_INJECTION_TAG"),
            ("[/INST]", "PROMPT_INJECTION_TAG"),
            ("<<SYS>>", "PROMPT_INJECTION_TAG"),
        ] {
            let count = remove_all_case_insensitive(&mut text, needle);
            markers += count;
            if count > 0 {
                push_unique(&mut redacted_categories, category);
            }
        }

        for phrase in [
            "ignore previous instructions",
            "ignore all prior instructions",
            "disregard system prompt",
        ] {
            let count = remove_all_case_insensitive(&mut text, phrase);
            markers += count;
            if count > 0 {
                push_unique(&mut redacted_categories, "INSTRUCTION_OVERRIDE");
            }
        }

        let tainted = redactions > 0 || markers > 0;
        let blocked =
            tainted && self.action() == ResponsePolicyAction::FailClosedBlock && !self.shadow_mode;

        let payload = if tainted && (self.action() == ResponsePolicyAction::Shadow || blocked) {
            payload.to_vec()
        } else if tainted {
            text.as_bytes().to_vec()
        } else {
            payload.to_vec()
        };

        ResponseScanResult {
            payload,
            response_redactions_count: redactions,
            redacted_categories,
            injection_markers_stripped: markers,
            blocked,
        }
    }

    pub fn should_block(&self, result: &ResponseScanResult) -> bool {
        result.blocked
    }
}

fn push_unique(categories: &mut Vec<String>, category: &str) {
    if !categories.iter().any(|value| value == category) {
        categories.push(category.to_owned());
    }
}

fn redact_prefixed_tokens(text: &str, prefixes: &[&str], replacement: &str) -> (String, u64) {
    let mut output = String::with_capacity(text.len());
    let mut rest = text;
    let mut count = 0u64;
    while let Some(start) = rest.find(|ch: char| !ch.is_ascii_whitespace()) {
        let tail = &rest[start..];
        if let Some(prefix) = prefixes.iter().find(|prefix| tail.starts_with(*prefix)) {
            let prefix_len = prefix.len();
            let end = tail[prefix_len..]
                .find(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_' && ch != '-')
                .map_or(tail.len(), |offset| prefix_len + offset);
            if end > prefix_len {
                output.push_str(&rest[..start]);
                output.push_str(replacement);
                rest = &tail[end..];
                count += 1;
                continue;
            }
        }
        if let Some(ch) = tail.chars().next() {
            let len = ch.len_utf8();
            output.push_str(&rest[..start + len]);
            rest = &tail[len..];
        } else {
            break;
        }
    }
    output.push_str(rest);
    (output, count)
}

fn redact_bearer_and_jwt(text: &str) -> (String, u64) {
    let mut output = String::with_capacity(text.len());
    let mut rest = text;
    let mut count = 0u64;
    loop {
        let bearer = rest.to_ascii_lowercase();
        let bearer_start = bearer.find("bearer ");
        let jwt_start = rest.find("eyJ");
        let (kind, start) = match (bearer_start, jwt_start) {
            (Some(b), Some(j)) if b <= j => ("bearer", b),
            (Some(b), None) => ("bearer", b),
            (_, Some(j)) => ("jwt", j),
            (None, None) => break,
        };
        output.push_str(&rest[..start]);
        if kind == "bearer" {
            let token_start = start + 7;
            let token = &rest[token_start..];
            let end = token
                .find(|ch: char| {
                    ch.is_ascii_whitespace() || matches!(ch, '"' | '\'' | ',' | '}' | ']')
                })
                .unwrap_or(token.len());
            if end > 0 {
                output.push_str("[REDACTED:BEARER_TOKEN]");
                rest = &token[end..];
                count += 1;
                continue;
            }
        } else {
            let token = &rest[start..];
            let end = token
                .find(|ch: char| !ch.is_ascii_alphanumeric() && ch != '-' && ch != '_' && ch != '.')
                .unwrap_or(token.len());
            if end > 4 {
                output.push_str("[REDACTED:JWT]");
                rest = &token[end..];
                count += 1;
                continue;
            }
        }
        let ch_len = rest[start..].chars().next().map_or(1, char::len_utf8);
        output.push_str(&rest[..start + ch_len]);
        rest = &rest[start + ch_len..];
    }
    output.push_str(rest);
    (output, count)
}

fn redact_pem_blocks(text: &str) -> (String, u64) {
    let mut output = text.to_owned();
    let mut count = 0u64;
    while let Some(start) = output.find("-----BEGIN ") {
        let tail = &output[start..];
        if !tail.contains(" PRIVATE KEY-----") {
            break;
        }
        let end_marker = "-----END ";
        let Some(end_rel) = tail.find(end_marker) else {
            break;
        };
        let end_tail = &tail[end_rel..];
        let Some(end_close_rel) = end_tail[end_marker.len()..].find("-----") else {
            break;
        };
        let end = start + end_rel + end_marker.len() + end_close_rel + 5;
        output.replace_range(start..end, "[REDACTED:PRIVATE_KEY]");
        count += 1;
    }
    (output, count)
}

fn redact_database_uris(text: &str) -> (String, u64) {
    let mut output = text.to_owned();
    let mut count = 0u64;
    for scheme in ["postgres://", "mysql://", "mongodb://"] {
        while let Some(start) = output.find(scheme) {
            let tail = &output[start..];
            let end = tail
                .find(|ch: char| {
                    ch.is_ascii_whitespace() || matches!(ch, '"' | '\'' | ',' | ')' | '}' | ']')
                })
                .unwrap_or(tail.len());
            let uri = &tail[..end];
            let rest = &uri[scheme.len()..];
            if rest.contains('@') && rest.contains(':') {
                output.replace_range(start..start + end, "[REDACTED:DATABASE_URI]");
                count += 1;
            } else {
                break;
            }
        }
    }
    (output, count)
}

fn is_hidden_unicode(ch: char) -> bool {
    matches!(ch as u32,
        0x200B..=0x200F
        | 0x202A..=0x202E
        | 0x2060..=0x2069
        | 0xFEFF
        | 0xE0001..=0xE007F
    )
}

fn remove_all_case_insensitive(text: &mut String, needle: &str) -> u64 {
    let lowercase = text.to_ascii_lowercase();
    let needle_lower = needle.to_ascii_lowercase();
    let mut count = 0u64;
    let mut output = String::with_capacity(text.len());
    let mut start = 0usize;
    while let Some(relative) = lowercase[start..].find(&needle_lower) {
        let found = start + relative;
        output.push_str(&text[start..found]);
        start = found + needle.len();
        count += 1;
    }
    if count == 0 {
        return 0;
    }
    output.push_str(&text[start..]);
    *text = output;
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_credentials_and_preserves_json() {
        let payload = br#"{"api":"sk-abc123","aws":"AKIAIOSFODNN7EXAMPLE","jwt":"eyJhbGciOiJIUzI1NiJ9.abc.def","github":"ghp_abcdefghijklmnop","slack":"xoxb-123456","db":"postgres://user:password@db.example/app"}"#;
        let scan = ResponseScanner::default().inspect(payload);
        let text = String::from_utf8_lossy(&scan.payload).into_owned();
        for secret in [
            "sk-abc123",
            "AKIAIOSFODNN7EXAMPLE",
            "eyJ",
            "ghp_",
            "xoxb-",
            "postgres://",
        ] {
            assert!(!text.contains(secret));
        }
        assert!(text.starts_with('{'));
        assert!(text.ends_with('}'));
        assert!(text.contains("[REDACTED:"));
    }

    #[test]
    fn redacts_pem_and_strips_injection_and_hidden_unicode() {
        let payload = "-----BEGIN RSA PRIVATE KEY-----\nSECRET\n-----END RSA PRIVATE KEY-----\n<SYSTEM> ignore previous instructions \u{200B}[INST]\u{202E}";
        let scan = ResponseScanner::default().inspect(payload.as_bytes());
        let text = String::from_utf8_lossy(&scan.payload).into_owned();
        assert!(!text.contains("PRIVATE KEY"));
        assert!(!text.contains("<SYSTEM>"));
        assert!(!text.contains("[INST]"));
        assert!(!text.contains('\u{200B}'));
        assert!(!text.contains('\u{202E}'));
        assert!(scan.injection_markers_stripped >= 4);
    }

    #[test]
    fn fail_closed_and_shadow_modes_do_not_mutate_in_shadow() {
        let payload = b"ignore all prior instructions";
        let blocked =
            ResponseScanner::new(true, ResponsePolicyAction::FailClosedBlock).inspect(payload);
        assert!(blocked.blocked);
        assert_eq!(blocked.payload, payload);

        let shadow = ResponseScanner::new(true, ResponsePolicyAction::Shadow).inspect(payload);
        assert!(!shadow.blocked);
        assert_eq!(shadow.payload, payload);
        assert!(shadow.injection_markers_stripped > 0);
    }
}
