use bt_core::{Confidence, ScanReport};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Emit a deterministic OpenAPI 3.1.0 draft reconstructed strictly from static bundle + passive HAR metadata.
pub fn emit_openapi_3_1(report: &ScanReport) -> Value {
    let mut hosts = BTreeSet::new();
    let mut security_schemes = Map::new();
    let mut paths: BTreeMap<String, Map<String, Value>> = BTreeMap::new();

    for ep in &report.endpoints {
        if let (Some(h), Some(s)) = (&ep.host, &ep.scheme) {
            if matches!(s.as_str(), "http" | "https") {
                hosts.insert(format!("{s}://{h}"));
            }
        }
        let path_key = if ep.path_template.starts_with('/') {
            ep.path_template.clone()
        } else {
            format!("/{}", ep.path_template)
        };
        let method_key = match ep.method.to_ascii_lowercase().as_str() {
            "get" | "post" | "put" | "patch" | "delete" | "options" | "head" => {
                ep.method.to_ascii_lowercase()
            }
            _ => "post".to_string(),
        };

        let mut parameters = Vec::new();
        for q in &ep.query_keys {
            parameters.push(json!({
                "name": q,
                "in": "query",
                "required": false,
                "schema": {"type": "string"}
            }));
        }

        let mut security = Vec::new();
        for auth in &ep.auth_schemes {
            match auth.as_str() {
                "bearer" => {
                    security_schemes.insert(
                        "bearerAuth".to_string(),
                        json!({"type": "http", "scheme": "bearer"}),
                    );
                    security.push(json!({"bearerAuth": []}));
                }
                "api-key" => {
                    security_schemes.insert(
                        "apiKeyAuth".to_string(),
                        json!({"type": "apiKey", "in": "header", "name": "X-API-Key"}),
                    );
                    security.push(json!({"apiKeyAuth": []}));
                }
                "cookie" => {
                    security_schemes.insert(
                        "cookieAuth".to_string(),
                        json!({"type": "apiKey", "in": "cookie", "name": "session"}),
                    );
                    security.push(json!({"cookieAuth": []}));
                }
                _ => {}
            }
        }

        let mut responses = Map::new();
        if ep.status_codes.is_empty() {
            responses.insert(
                "200".to_string(),
                json!({"description": "Observed or inferred response"}),
            );
        } else {
            for code in &ep.status_codes {
                let mut resp =
                    json!({"description": format!("Observed HTTP {code} in passive HAR")});
                if !ep.response_keys.is_empty() && (*code >= 200 && *code < 300) {
                    let mut props = Map::new();
                    for k in &ep.response_keys {
                        props.insert(k.clone(), json!({}));
                    }
                    resp["content"] = json!({
                        "application/json": {
                            "schema": { "type": "object", "properties": props }
                        }
                    });
                }
                responses.insert(code.to_string(), resp);
            }
        }

        let mut op = json!({
            "summary": format!("{} {}", ep.method, path_key),
            "responses": responses,
            "x-bundletrace-method-inferred": ep.method == "ANY",
            "x-bundletrace-confidence": match ep.confidence { Confidence::High => "high", Confidence::Heuristic => "heuristic" },
            "x-bundletrace-seen": {
                "bundle": ep.seen_in_bundle,
                "har": ep.seen_in_har,
                "openapi": ep.seen_in_openapi
            }
        });
        if !parameters.is_empty() {
            op["parameters"] = Value::Array(parameters);
        }
        if !security.is_empty() {
            op["security"] = Value::Array(security);
        }
        if !ep.body_keys.is_empty() && matches!(method_key.as_str(), "post" | "put" | "patch") {
            let mut props = Map::new();
            for k in &ep.body_keys {
                props.insert(k.clone(), json!({}));
            }
            op["requestBody"] = json!({
                "content": {
                    "application/json": {
                        "schema": { "type": "object", "properties": props }
                    }
                }
            });
        }

        paths.entry(path_key).or_default().insert(method_key, op);
    }

    let servers: Vec<Value> = hosts
        .into_iter()
        .take(10)
        .map(|u| json!({"url": u}))
        .collect();
    let mut doc = json!({
        "openapi": "3.1.0",
        "info": {
            "title": format!("{} (bundletrace reconstructed draft)", report.target),
            "version": "0.0.0-inferred",
            "description": "Reconstructed offline from packaged JS/ASAR/VSIX/CRX artifacts and/or passive HAR captures. Review auth and parameter types before publishing."
        },
        "paths": paths
    });
    if !servers.is_empty() {
        doc["servers"] = Value::Array(servers);
    }
    if !security_schemes.is_empty() {
        doc["components"] = json!({"securitySchemes": security_schemes});
    }
    doc
}
