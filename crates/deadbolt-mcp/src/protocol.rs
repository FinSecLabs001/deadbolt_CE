use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    #[serde(default)]
    pub params: Value,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolsCallParams {
    pub name: String,
    #[serde(default = "empty_arguments")]
    pub arguments: Value,
    #[serde(default, rename = "_meta")]
    pub meta: Option<serde_json::Map<String, Value>>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceReadParams {
    pub uri: String,
}

#[derive(Clone, Debug)]
pub enum McpOperation {
    ToolCall(ToolsCallParams),
    ResourceRead(ResourceReadParams),
    PassThrough,
    Unsupported,
}

impl JsonRpcRequest {
    pub fn validate(&self) -> Result<(), String> {
        if self.jsonrpc != "2.0" {
            return Err("jsonrpc must be exactly \"2.0\"".to_owned());
        }
        if self.method.is_empty() {
            return Err("method must not be empty".to_owned());
        }
        if let Some(id) = self.id.as_ref()
            && !(id.is_string() || id.as_i64().is_some() || id.as_u64().is_some())
        {
            return Err("id must be a string or integer".to_owned());
        }
        Ok(())
    }

    pub fn operation(&self) -> Result<McpOperation, String> {
        match self.method.as_str() {
            "tools/call" => {
                let params: ToolsCallParams = serde_json::from_value(self.params.clone())
                    .map_err(|error| format!("invalid tools/call params: {error}"))?;
                if params.name.trim().is_empty() {
                    return Err("tools/call params.name must not be empty".to_owned());
                }
                if !params.arguments.is_object() {
                    return Err("tools/call params.arguments must be an object".to_owned());
                }
                Ok(McpOperation::ToolCall(params))
            }
            "resources/read" => {
                let params: ResourceReadParams = serde_json::from_value(self.params.clone())
                    .map_err(|error| format!("invalid resources/read params: {error}"))?;
                if params.uri.trim().is_empty() {
                    return Err("resources/read params.uri must not be empty".to_owned());
                }
                Ok(McpOperation::ResourceRead(params))
            }
            "initialize"
            | "notifications/initialized"
            | "tools/list"
            | "resources/list"
            | "prompts/list" => Ok(McpOperation::PassThrough),
            _ => Ok(McpOperation::Unsupported),
        }
    }
}

impl JsonRpcResponse {
    pub fn error(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }
}

fn empty_arguments() -> Value {
    Value::Object(serde_json::Map::new())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{JsonRpcRequest, McpOperation};

    #[test]
    fn parses_tool_call_with_strict_parameters() -> Result<(), Box<dyn std::error::Error>> {
        let request: JsonRpcRequest = serde_json::from_value(json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": { "path": "data/file" }
            }
        }))?;

        request.validate()?;
        assert!(matches!(request.operation(), Ok(McpOperation::ToolCall(_))));
        Ok(())
    }

    #[test]
    fn rejects_unknown_tool_parameter_fields() -> Result<(), Box<dyn std::error::Error>> {
        let request: JsonRpcRequest = serde_json::from_value(json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": {},
                "unexpected": true
            }
        }))?;

        assert!(request.operation().is_err());
        Ok(())
    }
}
