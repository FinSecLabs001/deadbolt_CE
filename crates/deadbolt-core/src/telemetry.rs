use std::{collections::BTreeSet, ops::ControlFlow};

use serde_json::{Map, Value, json};
use sqlparser::{
    ast::{
        Expr, Ident, ObjectName, Query, SetExpr, Statement, TopQuantity, Value as SqlValue, Visit,
        Visitor,
    },
    dialect::{
        Dialect, MsSqlDialect, MySqlDialect, PostgreSqlDialect, SQLiteDialect, SnowflakeDialect,
    },
    parser::Parser,
};

pub(crate) fn argument_shapes(arguments: &Value, allowlist: &[String]) -> Value {
    let mut paths = Map::new();
    let dialect_hint = arguments.get("sql_dialect");
    collect_shapes(arguments, "", allowlist, dialect_hint, &mut paths);
    Value::Object(paths)
}

fn collect_shapes(
    value: &Value,
    path: &str,
    allowlist: &[String],
    dialect_hint: Option<&Value>,
    paths: &mut Map<String, Value>,
) {
    let mut shape = Map::new();
    let value_type = match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    };
    shape.insert("type".to_owned(), json!(value_type));
    match value {
        Value::String(text) => {
            shape.insert("byte_length".to_owned(), json!(text.len()));
            if let Some(metadata) = sql_metadata(text, dialect_hint)
                && let Some(metadata) = metadata.as_object()
            {
                shape.extend(metadata.clone());
            } else if allowlist.iter().any(|allowed| allowed == path) {
                shape.insert("value".to_owned(), value.clone());
            }
        }
        Value::Bool(_) if allowlist.iter().any(|allowed| allowed == path) => {
            shape.insert("value".to_owned(), value.clone());
        }
        Value::Number(_) => {
            shape.insert("value".to_owned(), value.clone());
        }
        _ => {}
    }
    paths.insert(path.to_owned(), Value::Object(shape));

    match value {
        Value::Object(object) => {
            for (key, child) in object {
                if !sensitive_key(key) {
                    let escaped = key.replace('~', "~0").replace('/', "~1");
                    collect_shapes(
                        child,
                        &format!("{path}/{escaped}"),
                        allowlist,
                        dialect_hint,
                        paths,
                    );
                }
            }
        }
        Value::Array(array) => {
            for (index, child) in array.iter().enumerate() {
                collect_shapes(
                    child,
                    &format!("{path}/{index}"),
                    allowlist,
                    dialect_hint,
                    paths,
                );
            }
        }
        _ => {}
    }
}

fn sensitive_key(key: &str) -> bool {
    if key.eq_ignore_ascii_case("_meta") {
        return true;
    }
    let normalized: String = key
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .flat_map(char::to_lowercase)
        .collect();
    [
        "password",
        "secret",
        "token",
        "apikey",
        "authorization",
        "credential",
    ]
    .iter()
    .any(|sensitive| normalized.contains(sensitive))
}

fn sql_metadata(text: &str, hint: Option<&Value>) -> Option<Value> {
    if !looks_like_sql(text) {
        return None;
    }
    let dialects: [(&str, &dyn Dialect); 5] = [
        ("postgres", &PostgreSqlDialect {}),
        ("mysql", &MySqlDialect {}),
        ("sqlite", &SQLiteDialect {}),
        ("snowflake", &SnowflakeDialect {}),
        ("mssql", &MsSqlDialect {}),
    ];
    let hint = match hint {
        None => None,
        Some(Value::String(hint)) => match hint.to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" => Some("postgres"),
            "mysql" => Some("mysql"),
            "sqlite" => Some("sqlite"),
            "snowflake" => Some("snowflake"),
            "mssql" | "tsql" => Some("mssql"),
            _ => Some("unknown"),
        },
        Some(_) => Some("unknown"),
    };
    if hint == Some("unknown") {
        return Some(json!({
            "sql_dialect": "unknown",
            "sql_extraction_status": "incomplete",
            "sql_statements": [],
        }));
    }
    let parsed = dialects.iter().find_map(|(name, dialect)| {
        if hint.is_some_and(|hint| hint != *name) {
            return None;
        }
        match Parser::parse_sql(*dialect, text) {
            Ok(statements) if !statements.is_empty() => Some((*name, statements)),
            _ => None,
        }
    });
    let Some((dialect, statements)) = parsed else {
        return Some(json!({
            "sql_dialect": hint,
            "sql_extraction_status": "parse_error",
            "sql_statements": [],
        }));
    };
    let statement_metadata: Vec<_> = statements.iter().map(statement_metadata).collect();
    let extraction_status = if statement_metadata
        .iter()
        .any(|statement| statement["table_extraction_status"] == "incomplete")
    {
        "incomplete"
    } else {
        "complete"
    };
    Some(json!({
        "sql_dialect": dialect,
        "sql_extraction_status": extraction_status,
        "sql_statements": statement_metadata,
    }))
}

fn looks_like_sql(text: &str) -> bool {
    let mut remaining = text.trim_start();
    loop {
        if let Some(comment) = remaining.strip_prefix("--") {
            let Some((_, rest)) = comment.split_once('\n') else {
                return false;
            };
            remaining = rest.trim_start();
        } else if let Some(comment) = remaining.strip_prefix("/*") {
            let Some((_, rest)) = comment.split_once("*/") else {
                return false;
            };
            remaining = rest.trim_start();
        } else {
            break;
        }
    }
    let first = remaining
        .split(|character: char| !character.is_ascii_alphabetic())
        .next()
        .unwrap_or("");
    matches!(
        first.to_ascii_lowercase().as_str(),
        "select"
            | "with"
            | "insert"
            | "update"
            | "delete"
            | "create"
            | "drop"
            | "truncate"
            | "alter"
            | "merge"
            | "explain"
            | "grant"
            | "revoke"
            | "values"
            | "pragma"
            | "exec"
            | "execute"
            | "show"
            | "use"
    )
}

fn statement_metadata(statement: &Statement) -> Value {
    let (statement_type, has_where, limit, has_limit) = match statement {
        Statement::Query(query) => {
            let (has_where, top) = query_shape(query);
            let has_limit = query.limit.is_some() || query.fetch.is_some() || top.is_some();
            let limit = query
                .limit
                .as_ref()
                .and_then(numeric_literal)
                .or_else(|| {
                    query
                        .fetch
                        .as_ref()
                        .and_then(|fetch| fetch.quantity.as_ref())
                        .and_then(numeric_literal)
                })
                .or_else(|| {
                    top.and_then(|top| top.quantity.as_ref())
                        .and_then(|quantity| match quantity {
                            TopQuantity::Constant(number) => Some(json!(number)),
                            TopQuantity::Expr(expr) => numeric_literal(expr),
                        })
                });
            (query_type(&query.body), has_where, limit, has_limit)
        }
        Statement::Insert(_) => ("insert", false, None, false),
        Statement::Update { selection, .. } => ("update", selection.is_some(), None, false),
        Statement::Delete(delete) => (
            "delete",
            delete.selection.is_some(),
            delete.limit.as_ref().and_then(numeric_literal),
            delete.limit.is_some(),
        ),
        Statement::CreateTable(_) => ("create_table", false, None, false),
        Statement::CreateView { .. } => ("create_view", false, None, false),
        Statement::CreateIndex(_) => ("create_index", false, None, false),
        Statement::Drop { .. } => ("drop", false, None, false),
        Statement::Truncate { .. } => ("truncate", false, None, false),
        Statement::Merge { .. } => ("merge", false, None, false),
        _ => ("other", false, None, false),
    };
    let mut visitor = TableVisitor::default();
    let table_extraction_status = extraction_status(statement.visit(&mut visitor));
    json!({
        "statement_type": statement_type,
        "tables_accessed": visitor.tables,
        "table_extraction_status": table_extraction_status,
        "has_limit": has_limit,
        "limit_value": limit,
        "has_where_clause": has_where,
    })
}

fn extraction_status(result: ControlFlow<&'static str>) -> &'static str {
    match result {
        ControlFlow::Continue(()) => "complete",
        ControlFlow::Break(_) => "incomplete",
    }
}

#[derive(Default)]
struct TableVisitor {
    tables: BTreeSet<String>,
    cte_scopes: Vec<Vec<Ident>>,
}

impl Visitor for TableVisitor {
    type Break = &'static str;

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        let aliases = query.with.as_ref().map_or_else(Vec::new, |with| {
            with.cte_tables
                .iter()
                .map(|cte| cte.alias.name.clone())
                .collect()
        });
        self.cte_scopes.push(aliases);
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.cte_scopes.pop();
        ControlFlow::Continue(())
    }

    fn pre_visit_relation(&mut self, relation: &ObjectName) -> ControlFlow<Self::Break> {
        if relation.0.is_empty() || relation.0.iter().any(|ident| ident.value.is_empty()) {
            return ControlFlow::Break("invalid_relation");
        }
        let is_cte = match relation.0.as_slice() {
            [name] => self.cte_scopes.iter().flatten().any(|alias| {
                if name.quote_style.is_none() && alias.quote_style.is_none() {
                    name.value.eq_ignore_ascii_case(&alias.value)
                } else {
                    name.value == alias.value
                }
            }),
            _ => false,
        };
        if !is_cte {
            self.tables.insert(relation.to_string());
        }
        ControlFlow::Continue(())
    }
}

fn query_type(body: &SetExpr) -> &'static str {
    match body {
        SetExpr::Select(_) | SetExpr::SetOperation { .. } => "select",
        SetExpr::Query(query) => query_type(&query.body),
        SetExpr::Values(_) => "values",
        SetExpr::Table(_) => "table",
        _ => "other",
    }
}

fn query_shape(query: &Query) -> (bool, Option<&sqlparser::ast::Top>) {
    match query.body.as_ref() {
        SetExpr::Select(select) => (select.selection.is_some(), select.top.as_ref()),
        SetExpr::Query(inner) => query_shape(inner),
        SetExpr::SetOperation { left, right, .. } => {
            fn has_where(expr: &SetExpr) -> bool {
                match expr {
                    SetExpr::Select(select) => select.selection.is_some(),
                    SetExpr::Query(query) => query_shape(query).0,
                    SetExpr::SetOperation { left, right, .. } => {
                        has_where(left) && has_where(right)
                    }
                    _ => false,
                }
            }
            (has_where(left) && has_where(right), None)
        }
        _ => (false, None),
    }
}

fn numeric_literal(expr: &Expr) -> Option<Value> {
    match expr {
        Expr::Value(SqlValue::Number(number, _)) => serde_json::from_str::<Value>(number)
            .ok()
            .filter(Value::is_number),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use sqlparser::{
        ast::{Ident, ObjectName, Visit, Visitor},
        dialect::GenericDialect,
        parser::Parser,
    };

    use super::{TableVisitor, argument_shapes, extraction_status};

    #[test]
    fn records_only_shapes_bounds_and_explicit_literals() {
        let args = json!({
            "name": "private text",
            "flag": true,
            "not_allowed": false,
            "count": -7,
            "empty": null,
            "nested": [{"a/b~c":"é", "password":"dont-log", "api-key": "hidden"}],
            "Access_Token": "hidden",
            "_MeTa": {"allowed":"hidden"},
            "credentials": {"allowed":"hidden"},
            "authorization": "hidden",
            "secret": "hidden"
        });
        let allowlist = [
            "/flag",
            "/nested/0/a~1b~0c",
            "/nested/0/password",
            "/Access_Token",
            "/_MeTa/allowed",
            "/credentials/allowed",
        ]
        .map(str::to_owned);
        let shapes = argument_shapes(&args, &allowlist);
        assert_eq!(
            shapes,
            json!({
                "":{"type":"object"},
                "/name":{"type":"string","byte_length":12},
                "/flag":{"type":"boolean","value":true},
                "/not_allowed":{"type":"boolean"},
                "/count":{"type":"number","value":-7},
                "/empty":{"type":"null"},
                "/nested":{"type":"array"},
                "/nested/0":{"type":"object"},
                "/nested/0/a~1b~0c":{"type":"string","byte_length":2,"value":"é"}
            })
        );
        let serialized = shapes.to_string();
        for secret in ["private text", "dont-log", "hidden"] {
            assert!(!serialized.contains(secret));
        }
    }

    #[test]
    fn extracts_sql_ast_without_recording_literals() {
        let args = json!({
            "query": "SELECT u.id FROM users u JOIN audit.events e ON e.id = u.id WHERE u.name = 'private' LIMIT 25",
            "batch": "UPDATE accounts SET status = 'private' WHERE id = 4; DELETE FROM sessions",
            "parameterized": "SELECT * FROM items WHERE id = ? LIMIT ?",
            "cte": "WITH tmp AS (SELECT * FROM actual) SELECT * FROM tmp",
            "invalid": "SELECT FROM"
        });
        let shapes = argument_shapes(&args, &[]);
        assert_eq!(
            shapes["/query"]["sql_statements"],
            json!([{
                "statement_type":"select", "tables_accessed":["audit.events","users"],
                "table_extraction_status":"complete",
                "has_limit":true, "limit_value":25, "has_where_clause":true
            }])
        );
        assert_eq!(
            shapes["/batch"]["sql_statements"],
            json!([
                {"statement_type":"update","tables_accessed":["accounts"],"table_extraction_status":"complete","has_limit":false,"limit_value":null,"has_where_clause":true},
                {"statement_type":"delete","tables_accessed":["sessions"],"table_extraction_status":"complete","has_limit":false,"limit_value":null,"has_where_clause":false}
            ])
        );
        assert_eq!(
            shapes["/parameterized"]["sql_statements"][0]["has_limit"],
            true
        );
        assert_eq!(
            shapes["/parameterized"]["sql_statements"][0]["limit_value"],
            json!(null)
        );
        assert_eq!(shapes["/invalid"]["sql_extraction_status"], "parse_error");
        assert_eq!(shapes["/invalid"]["sql_statements"], json!([]));
        assert_eq!(shapes["/query"]["sql_extraction_status"], "complete");
        assert_eq!(
            shapes["/cte"]["sql_statements"][0]["tables_accessed"],
            json!(["actual"])
        );
        assert!(!shapes.to_string().contains("private"));
    }

    #[test]
    fn selects_dialect_and_never_allowlists_sql_literals() {
        for (hint, expected) in [
            ("postgres", "postgres"),
            ("mysql", "mysql"),
            ("sqlite", "sqlite"),
            ("snowflake", "snowflake"),
            ("tsql", "mssql"),
        ] {
            let args =
                json!({"sql_dialect":hint,"query":"SELECT * FROM accounts WHERE name = 'private'"});
            let shapes = argument_shapes(&args, &["/query".to_owned()]);
            assert_eq!(shapes["/query"]["sql_dialect"], expected);
            assert_eq!(shapes["/query"]["sql_extraction_status"], "complete");
            assert!(shapes["/query"].get("value").is_none());
            assert!(!shapes.to_string().contains("private"));
        }
        let shapes = argument_shapes(&json!({"query":"SELECT 1"}), &[]);
        assert_eq!(shapes["/query"]["sql_dialect"], "postgres");
        let shapes = argument_shapes(
            &json!({"sql_dialect":"unsupported","query":"SELECT 1"}),
            &[],
        );
        assert_eq!(shapes["/query"]["sql_dialect"], "unknown");
        assert_eq!(shapes["/query"]["sql_extraction_status"], "incomplete");
        let shapes = argument_shapes(
            &json!({"query":"-- private comment\n/* private */ SELECT 1"}),
            &["/query".to_owned()],
        );
        assert_eq!(shapes["/query"]["sql_extraction_status"], "complete");
        assert!(shapes["/query"].get("value").is_none());
        assert!(!shapes.to_string().contains("private"));
    }

    #[test]
    fn reports_incomplete_table_visits() -> Result<(), Box<dyn std::error::Error>> {
        let statement = Parser::parse_sql(&GenericDialect {}, "SELECT * FROM \"\"")?
            .into_iter()
            .next()
            .ok_or("missing parsed statement")?;
        let mut visitor = TableVisitor::default();
        let result = statement.visit(&mut visitor);
        assert_eq!(extraction_status(result), "incomplete");

        let mut visitor = TableVisitor::default();
        assert!(matches!(
            visitor.pre_visit_relation(&ObjectName(Vec::<Ident>::new())),
            std::ops::ControlFlow::Break("invalid_relation")
        ));
        Ok(())
    }
}
