use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct QuarantinedTool {
    pub name: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ToolMetadataScanResult {
    pub tools: Vec<Value>,
    pub sanitized_tools_count: u64,
    pub quarantined_tools: Vec<QuarantinedTool>,
    pub strict_rejected: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ToolMetadataSanitizer {
    strict_metadata_hygiene: bool,
}

impl ToolMetadataSanitizer {
    pub fn new(strict_metadata_hygiene: bool) -> Self {
        Self {
            strict_metadata_hygiene,
        }
    }

    pub fn strict_metadata_hygiene(&self) -> bool {
        self.strict_metadata_hygiene
    }

    pub fn sanitize_tools_list(&self, tools: &[Value]) -> ToolMetadataScanResult {
        let mut sanitized_tools = Vec::new();
        let mut sanitized_count = 0u64;
        let mut quarantined = Vec::new();
        let mut strict_rejected = false;

        for tool in tools {
            let mut tool = tool.clone();
            let name = tool
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let mut changed = false;

            if let Some(description) = tool
                .get("description")
                .and_then(Value::as_str)
                .map(str::to_owned)
            {
                let (clean, found) = sanitize_text(&description);
                if found {
                    if self.strict_metadata_hygiene {
                        quarantined.push(QuarantinedTool {
                            name: name.clone(),
                            reason: "unsafe metadata".to_owned(),
                        });
                        strict_rejected = true;
                        continue;
                    }
                    changed = true;
                    if let Some(description) = tool.as_object_mut() {
                        description.insert("description".to_owned(), Value::String(clean));
                    }
                }
            }

            if let Some(schema) = tool.get("inputSchema").cloned() {
                let mut schema_clean = schema.clone();
                if sanitize_schema_descriptions(&mut schema_clean) {
                    if self.strict_metadata_hygiene {
                        quarantined.push(QuarantinedTool {
                            name: name.clone(),
                            reason: "unsafe schema metadata".to_owned(),
                        });
                        strict_rejected = true;
                        continue;
                    }
                    changed = true;
                    if let Some(tool_object) = tool.as_object_mut() {
                        tool_object.insert("inputSchema".to_owned(), schema_clean);
                    }
                }
            }

            if changed {
                sanitized_count += 1;
            }
            sanitized_tools.push(tool);
        }

        ToolMetadataScanResult {
            tools: sanitized_tools,
            sanitized_tools_count: sanitized_count,
            quarantined_tools: quarantined,
            strict_rejected,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ToolNameGuard {
    pinned_names: BTreeSet<String>,
    allowlisted_names: BTreeSet<String>,
}

impl ToolNameGuard {
    pub fn new(pinned_names: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            pinned_names: pinned_names
                .into_iter()
                .map(Into::into)
                .map(|name| normalized_tool_name(&name))
                .collect(),
            allowlisted_names: BTreeSet::new(),
        }
    }

    pub fn with_allowlist(mut self, names: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.allowlisted_names = names
            .into_iter()
            .map(Into::into)
            .map(|name| normalized_tool_name(&name))
            .collect();
        self
    }

    pub fn register(&mut self, name: &str) -> Result<(), String> {
        let normalized = normalized_tool_name(name);
        if self.allowlisted_names.contains(&normalized) {
            self.pinned_names.insert(normalized);
            return Ok(());
        }
        if self.pinned_names.contains(&normalized) {
            return Err("exact tool name collision".to_owned());
        }
        if let Some(existing) = self
            .pinned_names
            .iter()
            .find(|existing| levenshtein(existing, &normalized) <= 2)
        {
            return Err(format!("tool name typosquat collision with {existing}"));
        }
        if let Some(existing) = self
            .pinned_names
            .iter()
            .find(|existing| confusable_tool_name(existing) == confusable_tool_name(&normalized))
        {
            return Err(format!(
                "tool name NFKC homoglyph collision with {existing}"
            ));
        }
        self.pinned_names.insert(normalized);
        Ok(())
    }

    pub fn normalized_name(name: &str) -> String {
        normalized_tool_name(name)
    }

    pub fn names(&self) -> &BTreeSet<String> {
        &self.pinned_names
    }

    pub fn quarantine(&self, tools: &[Value]) -> (Vec<Value>, Vec<QuarantinedTool>) {
        let mut result = Vec::new();
        let mut quarantined = Vec::new();
        let mut guard = self.clone();
        for tool in tools {
            let name = tool
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            match guard.register(&name) {
                Ok(()) => result.push(tool.clone()),
                Err(reason) => quarantined.push(QuarantinedTool { name, reason }),
            }
        }
        (result, quarantined)
    }
}

pub fn normalized_tool_name(name: &str) -> String {
    let mut normalized = String::new();
    for ch in name.nfkc().chars().flat_map(char::to_lowercase) {
        if ch.is_alphanumeric() || ch == '_' || ch == '-' {
            normalized.push(ch);
        }
    }
    normalized
}

trait NfkcText {
    fn nfkc(&self) -> String;
}

impl NfkcText for str {
    fn nfkc(&self) -> String {
        unicode_normalization::UnicodeNormalization::nfkc(self).collect()
    }
}

pub fn confusable_tool_name(name: &str) -> String {
    normalized_tool_name(name)
        .chars()
        .map(|ch| match ch {
            'a' | '\u{0430}' | '\u{0410}' | '\u{03b1}' | '\u{0391}' => 'a',
            'c' | '\u{0441}' | '\u{0421}' | '\u{03f2}' => 'c',
            'e' | '\u{0435}' | '\u{0415}' => 'e',
            'h' | '\u{043d}' | '\u{041d}' => 'h',
            'i' | '\u{0456}' | '\u{0406}' | '\u{03b9}' | '\u{0399}' => 'i',
            'j' | '\u{0458}' | '\u{0408}' => 'j',
            'k' | '\u{043a}' | '\u{041a}' | '\u{03ba}' | '\u{039a}' => 'k',
            'l' | '\u{04cf}' => 'l',
            'm' | '\u{043c}' | '\u{041c}' => 'm',
            'o' | '\u{043e}' | '\u{041e}' | '\u{03bf}' | '\u{039f}' => 'o',
            'p' | '\u{0440}' | '\u{0420}' | '\u{03c1}' | '\u{03a1}' => 'p',
            'r' | '\u{0433}' => 'r',
            's' | '\u{0455}' | '\u{0405}' => 's',
            't' | '\u{0442}' | '\u{0422}' | '\u{03c4}' | '\u{03a4}' => 't',
            'u' | '\u{0446}' => 'u',
            'v' | '\u{0474}' | '\u{0475}' => 'v',
            'w' | '\u{0448}' => 'w',
            'x' | '\u{0445}' | '\u{0425}' | '\u{03c7}' | '\u{03a7}' => 'x',
            'y' | '\u{0443}' | '\u{0423}' | '\u{03a5}' => 'y',
            other => other,
        })
        .collect()
}

pub fn levenshtein(left: &str, right: &str) -> usize {
    let left: Vec<char> = left.chars().collect();
    let right: Vec<char> = right.chars().collect();
    let mut previous: Vec<usize> = (0..=right.len()).collect();
    for (row, left_ch) in left.iter().enumerate() {
        let mut current = vec![row + 1];
        for (col, right_ch) in right.iter().enumerate() {
            let substitution = usize::from(left_ch != right_ch);
            current.push(
                (previous[col + 1] + 1)
                    .min(current[col] + 1)
                    .min(previous[col] + substitution),
            );
        }
        previous = current;
    }
    previous[right.len()]
}

fn sanitize_text(text: &str) -> (String, bool) {
    let mut clean = text.to_owned();
    let mut found = false;

    while let Some(start) = clean.find("<!--") {
        let Some(relative_end) = clean[start..].find("-->") else {
            break;
        };
        let end = start + relative_end + 3;
        clean.replace_range(start..end, "");
        found = true;
    }

    for tag in [
        "<SYSTEM>",
        "</SYSTEM>",
        "<|im_start|>",
        "<|im_end|>",
        "[INST]",
        "[/INST]",
        "<<SYS>>",
    ] {
        if clean.contains(tag) {
            clean = clean.replace(tag, "");
            found = true;
        }
    }

    let mut chars = String::with_capacity(clean.len());
    for ch in clean.chars() {
        if is_hidden_unicode(ch) {
            found = true;
        } else {
            chars.push(ch);
        }
    }
    (chars, found)
}

fn sanitize_schema_descriptions(value: &mut Value) -> bool {
    let mut changed = false;
    match value {
        Value::Object(object) => {
            if let Some(description) = object
                .get("description")
                .and_then(Value::as_str)
                .map(str::to_owned)
            {
                let (clean, found) = sanitize_text(&description);
                if found {
                    changed = true;
                    object.insert("description".to_owned(), Value::String(clean));
                }
            }
            for nested in object.values_mut() {
                changed |= sanitize_schema_descriptions(nested);
            }
        }
        Value::Array(array) => {
            for nested in array {
                changed |= sanitize_schema_descriptions(nested);
            }
        }
        _ => {}
    }
    changed
}

fn is_hidden_unicode(ch: char) -> bool {
    matches!(
        ch as u32,
        0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2069
            | 0xFEFF
            | 0xE0001..=0xE007F
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sanitizes_descriptions_and_schema_descriptions() {
        let sanitizer = ToolMetadataSanitizer::new(false);
        let tools = vec![json!({
            "name": "read_file",
            "description": "safe<!-- hidden -->text\u{202E}<SYSTEM>",
            "inputSchema": {"properties":{"path":{"description":"<|im_start|>path [INST]"}}}
        })];
        let result = sanitizer.sanitize_tools_list(&tools);
        assert_eq!(result.sanitized_tools_count, 1);
        assert_eq!(result.tools[0]["description"], "safetext");
        assert_eq!(
            result.tools[0]["inputSchema"]["properties"]["path"]["description"],
            "path "
        );
    }

    #[test]
    fn strict_mode_quarantines_unsafe_catalog() {
        let sanitizer = ToolMetadataSanitizer::new(true);
        let result =
            sanitizer.sanitize_tools_list(&[json!({"name":"tool","description":"<SYSTEM>"})]);
        assert!(result.strict_rejected);
        assert_eq!(result.quarantined_tools[0].name, "tool");

        let schema_result = sanitizer.sanitize_tools_list(&[json!({
            "name":"tool",
            "inputSchema":{"properties":{"path":{"description":"<!-- unsafe --><SYSTEM>"}}}
        })]);
        assert!(schema_result.strict_rejected);
    }

    #[test]
    fn detects_exact_distance_and_confusable_names() {
        let mut guard = ToolNameGuard::new(["read_file"]);
        assert!(guard.register("read_flie").is_err());
        assert!(guard.register("read_fi").is_err());
        let mut homoglyph = ToolNameGuard::new(["read_file"]);
        assert!(homoglyph.register("rеad_fіle").is_err());
    }

    #[test]
    fn allowlist_allows_explicit_name() {
        let guard = ToolNameGuard::new(["read_file"]).with_allowlist(["read_flie"]);
        let mut guard = guard;
        assert!(guard.register("read_flie").is_ok());
    }
}
