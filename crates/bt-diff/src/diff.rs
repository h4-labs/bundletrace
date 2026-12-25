use bt_core::{Finding, ScanReport, Severity, WebMcpTool};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointAuthChange {
    pub method: String,
    pub path_template: String,
    pub before_auth: Vec<String>,
    pub after_auth: Vec<String>,
    pub scheme_downgrade: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcRegression {
    pub channel: String,
    pub reason: String,
    pub file: String,
    pub line: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentChange {
    pub name: String,
    pub before_version: Option<String>,
    pub after_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebMcpChange {
    pub name: String,
    pub before_sha256: String,
    pub after_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffReport {
    pub before_target: String,
    pub after_target: String,
    pub endpoints_added: Vec<String>,
    pub endpoints_removed: Vec<String>,
    pub auth_changes: Vec<EndpointAuthChange>,
    pub services_added: Vec<String>,
    pub services_removed: Vec<String>,
    pub ipc_added: Vec<String>,
    pub ipc_removed: Vec<String>,
    pub ipc_regressions: Vec<IpcRegression>,
    pub webmcp_added: Vec<String>,
    pub webmcp_removed: Vec<String>,
    pub webmcp_changed: Vec<WebMcpChange>,
    pub server_actions_added: Vec<String>,
    pub server_actions_removed: Vec<String>,
    pub crypto_regressions: Vec<String>,
    pub components_added: Vec<ComponentChange>,
    pub components_removed: Vec<ComponentChange>,
    pub components_updated: Vec<ComponentChange>,
    pub permissions_added: Vec<String>,
    pub findings_new: Vec<Finding>,
    pub findings_resolved: Vec<Finding>,
}

impl DiffReport {
    pub fn max_regression_severity(&self) -> Option<Severity> {
        let mut max = self.findings_new.iter().map(|f| f.severity).max();
        let bump = |cur: &mut Option<Severity>, s: Severity| {
            *cur = Some(match *cur {
                Some(prev) if prev > s => prev,
                _ => s,
            });
        };
        if self.auth_changes.iter().any(|c| c.scheme_downgrade) {
            bump(&mut max, Severity::High);
        }
        if !self.ipc_regressions.is_empty() || !self.webmcp_changed.is_empty() {
            bump(&mut max, Severity::High);
        }
        if !self.permissions_added.is_empty() {
            bump(&mut max, Severity::Medium);
        }
        if !self.crypto_regressions.is_empty() {
            bump(&mut max, Severity::Medium);
        }
        max
    }
}

pub fn diff_reports(before: &ScanReport, after: &ScanReport) -> DiffReport {
    let ep_key = |m: &str, p: &str| format!("{} {}", m.to_ascii_uppercase(), p);
    let before_eps: BTreeMap<String, _> = before
        .endpoints
        .iter()
        .map(|e| (ep_key(&e.method, &e.path_template), e))
        .collect();
    let after_eps: BTreeMap<String, _> = after
        .endpoints
        .iter()
        .map(|e| (ep_key(&e.method, &e.path_template), e))
        .collect();

    let endpoints_added: Vec<String> = after_eps
        .keys()
        .filter(|k| !before_eps.contains_key(*k))
        .cloned()
        .collect();
    let endpoints_removed: Vec<String> = before_eps
        .keys()
        .filter(|k| !after_eps.contains_key(*k))
        .cloned()
        .collect();

    let mut auth_changes = Vec::new();
    for (k, a) in &after_eps {
        if let Some(b) = before_eps.get(k) {
            let scheme_downgrade = matches!(
                (b.scheme.as_deref(), a.scheme.as_deref()),
                (Some("https"), Some("http")) | (Some("wss"), Some("ws"))
            );
            let lost_auth = !b.auth_schemes.is_empty()
                && b.auth_schemes.iter().any(|s| !a.auth_schemes.contains(s));
            if scheme_downgrade || lost_auth {
                auth_changes.push(EndpointAuthChange {
                    method: a.method.clone(),
                    path_template: a.path_template.clone(),
                    before_auth: b.auth_schemes.clone(),
                    after_auth: a.auth_schemes.clone(),
                    scheme_downgrade,
                });
            }
        }
    }

    let b_svc: BTreeSet<String> = before
        .external_services
        .iter()
        .map(|s| s.host.clone())
        .collect();
    let a_svc: BTreeSet<String> = after
        .external_services
        .iter()
        .map(|s| s.host.clone())
        .collect();
    let services_added: Vec<String> = a_svc.difference(&b_svc).cloned().collect();
    let services_removed: Vec<String> = b_svc.difference(&a_svc).cloned().collect();

    let ipc_id = |ch: &bt_core::IpcChannel| format!("{:?}:{}", ch.direction, ch.channel);
    let b_ipc: BTreeMap<String, _> = before.ipc_channels.iter().map(|c| (ipc_id(c), c)).collect();
    let a_ipc: BTreeMap<String, _> = after.ipc_channels.iter().map(|c| (ipc_id(c), c)).collect();
    let ipc_added: Vec<String> = a_ipc
        .keys()
        .filter(|k| !b_ipc.contains_key(*k))
        .cloned()
        .collect();
    let ipc_removed: Vec<String> = b_ipc
        .keys()
        .filter(|k| !a_ipc.contains_key(*k))
        .cloned()
        .collect();
    let mut ipc_regressions = Vec::new();
    for (k, a) in &a_ipc {
        if let Some(b) = b_ipc.get(k) {
            if b.has_sender_check && !a.has_sender_check {
                ipc_regressions.push(IpcRegression {
                    channel: a.channel.clone(),
                    reason: "sender frame/origin check removed".to_string(),
                    file: a.file.clone(),
                    line: a.line,
                });
            }
            if b.has_validation_hint && !a.has_validation_hint {
                ipc_regressions.push(IpcRegression {
                    channel: a.channel.clone(),
                    reason: "argument validation check removed".to_string(),
                    file: a.file.clone(),
                    line: a.line,
                });
            }
        }
    }

    let b_wm: BTreeMap<&str, &WebMcpTool> = before
        .webmcp_tools
        .iter()
        .map(|t| (t.name.as_str(), t))
        .collect();
    let a_wm: BTreeMap<&str, &WebMcpTool> = after
        .webmcp_tools
        .iter()
        .map(|t| (t.name.as_str(), t))
        .collect();
    let webmcp_added: Vec<String> = a_wm
        .keys()
        .filter(|k| !b_wm.contains_key(*k))
        .map(|s| (*s).to_string())
        .collect();
    let webmcp_removed: Vec<String> = b_wm
        .keys()
        .filter(|k| !a_wm.contains_key(*k))
        .map(|s| (*s).to_string())
        .collect();
    let mut webmcp_changed = Vec::new();
    for (k, a) in &a_wm {
        if let Some(b) = b_wm.get(k) {
            if b.schema_sha256 != a.schema_sha256 {
                webmcp_changed.push(WebMcpChange {
                    name: (*k).to_string(),
                    before_sha256: b.schema_sha256.clone(),
                    after_sha256: a.schema_sha256.clone(),
                });
            }
        }
    }

    let b_sa: BTreeSet<String> = before.server_actions.iter().map(|s| s.id.clone()).collect();
    let a_sa: BTreeSet<String> = after.server_actions.iter().map(|s| s.id.clone()).collect();
    let server_actions_added: Vec<String> = a_sa.difference(&b_sa).cloned().collect();
    let server_actions_removed: Vec<String> = b_sa.difference(&a_sa).cloned().collect();

    let b_weak_crypto: BTreeSet<String> = before
        .crypto_assets
        .iter()
        .filter(|c| c.is_weak)
        .map(|c| format!("{}@{}", c.algorithm, c.file))
        .collect();
    let crypto_regressions: Vec<String> = after
        .crypto_assets
        .iter()
        .filter(|c| c.is_weak)
        .map(|c| format!("{}@{}", c.algorithm, c.file))
        .filter(|k| !b_weak_crypto.contains(k))
        .collect();

    let b_comp: BTreeMap<&str, Option<&str>> = before
        .components
        .iter()
        .map(|c| (c.name.as_str(), c.version.as_deref()))
        .collect();
    let a_comp: BTreeMap<&str, Option<&str>> = after
        .components
        .iter()
        .map(|c| (c.name.as_str(), c.version.as_deref()))
        .collect();
    let mut components_added = Vec::new();
    let mut components_removed = Vec::new();
    let mut components_updated = Vec::new();
    for (name, av) in &a_comp {
        match b_comp.get(name) {
            None => components_added.push(ComponentChange {
                name: (*name).to_string(),
                before_version: None,
                after_version: av.map(str::to_string),
            }),
            Some(bv) if bv != av => components_updated.push(ComponentChange {
                name: (*name).to_string(),
                before_version: bv.map(str::to_string),
                after_version: av.map(str::to_string),
            }),
            _ => {}
        }
    }
    for (name, bv) in &b_comp {
        if !a_comp.contains_key(name) {
            components_removed.push(ComponentChange {
                name: (*name).to_string(),
                before_version: bv.map(str::to_string),
                after_version: None,
            });
        }
    }

    let b_perms: BTreeSet<String> = before
        .extension
        .as_ref()
        .map(|e| {
            e.permissions
                .iter()
                .chain(e.host_permissions.iter())
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let a_perms: BTreeSet<String> = after
        .extension
        .as_ref()
        .map(|e| {
            e.permissions
                .iter()
                .chain(e.host_permissions.iter())
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let permissions_added: Vec<String> = a_perms.difference(&b_perms).cloned().collect();

    let b_fp: BTreeSet<&str> = before
        .findings
        .iter()
        .map(|f| f.fingerprint.as_str())
        .collect();
    let a_fp: BTreeSet<&str> = after
        .findings
        .iter()
        .map(|f| f.fingerprint.as_str())
        .collect();
    let findings_new: Vec<Finding> = after
        .findings
        .iter()
        .filter(|f| !b_fp.contains(f.fingerprint.as_str()))
        .cloned()
        .collect();
    let findings_resolved: Vec<Finding> = before
        .findings
        .iter()
        .filter(|f| !a_fp.contains(f.fingerprint.as_str()))
        .cloned()
        .collect();

    DiffReport {
        before_target: before.target.clone(),
        after_target: after.target.clone(),
        endpoints_added,
        endpoints_removed,
        auth_changes,
        services_added,
        services_removed,
        ipc_added,
        ipc_removed,
        ipc_regressions,
        webmcp_added,
        webmcp_removed,
        webmcp_changed,
        server_actions_added,
        server_actions_removed,
        crypto_regressions,
        components_added,
        components_removed,
        components_updated,
        permissions_added,
        findings_new,
        findings_resolved,
    }
}
