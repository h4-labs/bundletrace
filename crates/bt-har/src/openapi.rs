use bt_core::redact::sha256_hex;
use bt_core::util::{normalize_route_path, parse_host_scheme};
use bt_core::{Confidence, EndpointRecord, RouteSource, ScanLimits, SourceLocation};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum OpenApiError {
    #[error("failed to read OpenAPI file '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("OpenAPI file exceeds limit ({limit} bytes)")]
    TooLarge { limit: usize },
    #[error("failed to parse OpenAPI JSON/YAML: {0}")]
    Parse(String),
}

pub fn parse_openapi_file(
    path: &Path,
    limits: &ScanLimits,
) -> Result<Vec<EndpointRecord>, OpenApiError> {
    let meta = fs::metadata(path).map_err(|e| OpenApiError::Io {
        path: path.display().to_string(),
        source: e,
    })?;
    if meta.len() > limits.max_file_bytes as u64 {
        return Err(OpenApiError::TooLarge {
            limit: limits.max_file_bytes,
        });
    }
    let bytes = fs::read(path).map_err(|e| OpenApiError::Io {
        path: path.display().to_string(),
        source: e,
    })?;
    let label = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("openapi.json");
    parse_openapi_bytes(&bytes, label)
}

pub fn parse_openapi_bytes(
    bytes: &[u8],
    source_label: &str,
) -> Result<Vec<EndpointRecord>, OpenApiError> {
    let root: Value = if bytes.iter().copied().find(|b| !b.is_ascii_whitespace()) == Some(b'{') {
        serde_json::from_slice(bytes).map_err(|e| OpenApiError::Parse(e.to_string()))?
    } else {
        serde_yaml_ng::from_slice(bytes).map_err(|e| OpenApiError::Parse(e.to_string()))?
    };

    let (base_host, base_scheme, base_path) = root
        .get("servers")
        .and_then(Value::as_array)
        .and_then(|s| s.first())
        .and_then(|s| s.get("url"))
        .and_then(Value::as_str)
        .map(|u| {
            let hs = parse_host_scheme(u);
            let p = url::Url::parse(u)
                .ok()
                .map(|pu| pu.path().trim_end_matches('/').to_string())
                .unwrap_or_default();
            match hs {
                Some((h, s)) => (Some(h), Some(s), p),
                None => (None, None, p),
            }
        })
        .unwrap_or((None, None, String::new()));

    let root_auth = extract_security_names(root.get("security"));

    let Some(paths) = root.get("paths").and_then(Value::as_object) else {
        return Ok(Vec::new());
    };

    let mut out = Vec::new();
    for (raw_path, path_item) in paths {
        let Some(item_obj) = path_item.as_object() else {
            continue;
        };
        let joined = if !base_path.is_empty() && !raw_path.starts_with(&base_path) {
            format!("{base_path}/{}", raw_path.trim_start_matches('/'))
        } else {
            raw_path.clone()
        };
        let norm_path = normalize_route_path(&joined);
        for method_key in ["get", "post", "put", "patch", "delete", "options", "head"] {
            let Some(op) = item_obj.get(method_key).and_then(Value::as_object) else {
                continue;
            };
            let method = method_key.to_ascii_uppercase();
            let mut auth_schemes = if op.contains_key("security") {
                extract_security_names(op.get("security"))
            } else {
                root_auth.clone()
            };
            auth_schemes.sort();
            auth_schemes.dedup();

            let mut query_keys = BTreeSet::new();
            for params_src in [item_obj.get("parameters"), op.get("parameters")] {
                if let Some(Value::Array(params)) = params_src {
                    for p in params {
                        if p.get("in").and_then(Value::as_str) == Some("query") {
                            if let Some(name) = p.get("name").and_then(Value::as_str) {
                                query_keys.insert(name.to_string());
                            }
                        }
                    }
                }
            }

            let mut body_keys = BTreeSet::new();
            if let Some(props) = op
                .get("requestBody")
                .and_then(|rb| rb.get("content"))
                .and_then(|c| c.get("application/json"))
                .and_then(|j| j.get("schema"))
                .and_then(|s| s.get("properties"))
                .and_then(Value::as_object)
            {
                for k in props.keys().take(64) {
                    body_keys.insert(k.clone());
                }
            }

            let mut status_codes = Vec::new();
            if let Some(resps) = op.get("responses").and_then(Value::as_object) {
                for code in resps.keys() {
                    if let Ok(n) = code.parse::<u16>() {
                        status_codes.push(n);
                    }
                }
                status_codes.sort();
            }

            let id =
                sha256_hex(format!("openapi|{method}|{norm_path}").as_bytes())[..12].to_string();
            out.push(EndpointRecord {
                id,
                method,
                path_template: norm_path.clone(),
                host: base_host.clone(),
                scheme: base_scheme.clone(),
                sources: vec![RouteSource::OpenApi],
                auth_schemes,
                query_keys: query_keys.into_iter().collect(),
                body_keys: body_keys.into_iter().collect(),
                response_keys: Vec::new(),
                status_codes,
                locations: vec![SourceLocation {
                    file: source_label.to_string(),
                    line: 1,
                    col: 1,
                }],
                confidence: Confidence::High,
                seen_in_bundle: false,
                seen_in_har: false,
                seen_in_openapi: true,
            });
        }
    }
    Ok(out)
}

fn extract_security_names(sec: Option<&Value>) -> Vec<String> {
    let mut names = Vec::new();
    let Some(Value::Array(arr)) = sec else {
        return names;
    };
    for obj in arr {
        if let Some(map) = obj.as_object() {
            for k in map.keys() {
                names.push(k.to_ascii_lowercase());
            }
        }
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_yaml_and_json_openapi() {
        let yaml = r#"
openapi: 3.1.0
servers:
  - url: https://api.example.com/v1
security:
  - bearerAuth: []
paths:
  /users/{id}:
    get:
      parameters:
        - in: query
          name: include
      responses:
        '200':
          description: ok
"#;
        let eps = parse_openapi_bytes(yaml.as_bytes(), "api.yaml").unwrap();
        assert_eq!(eps.len(), 1);
        assert_eq!(eps[0].method, "GET");
        assert_eq!(eps[0].path_template, "/v1/users/{param}");
        assert_eq!(eps[0].query_keys, vec!["include"]);
        assert_eq!(eps[0].auth_schemes, vec!["bearerauth"]);
        assert!(eps[0].seen_in_openapi);
    }
}
