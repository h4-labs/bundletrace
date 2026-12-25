use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::io::{self, Write};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Text,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
}

impl LogLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            LogLevel::Error => "error",
            LogLevel::Warn => "warn",
            LogLevel::Info => "info",
            LogLevel::Debug => "debug",
        }
    }
}

/// Structured logger writing strictly to stderr so stdout remains clean machine output.
#[derive(Clone)]
pub struct Logger {
    format: LogFormat,
    level: LogLevel,
    lock: Arc<Mutex<()>>,
}

impl Logger {
    pub fn new(format: LogFormat, level: LogLevel) -> Self {
        Self {
            format,
            level,
            lock: Arc::new(Mutex::new(())),
        }
    }

    pub fn silent() -> Self {
        Self::new(LogFormat::Text, LogLevel::Error)
    }

    pub fn enabled(&self, level: LogLevel) -> bool {
        level <= self.level
    }

    pub fn log(&self, level: LogLevel, event: &str, msg: &str, fields: &[(&str, Value)]) {
        if !self.enabled(level) {
            return;
        }
        let _guard = self.lock.lock().ok();
        let ts = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let mut stderr = io::stderr().lock();
        match self.format {
            LogFormat::Json => {
                let mut obj = Map::new();
                obj.insert("ts".into(), Value::String(ts));
                obj.insert("level".into(), Value::String(level.as_str().into()));
                obj.insert("event".into(), Value::String(event.into()));
                obj.insert("msg".into(), Value::String(msg.into()));
                for (k, v) in fields {
                    obj.insert((*k).into(), v.clone());
                }
                if let Ok(line) = serde_json::to_string(&Value::Object(obj)) {
                    let _ = writeln!(stderr, "{line}");
                }
            }
            LogFormat::Text => {
                let mut line =
                    format!("[{ts}] {:<5} {event}: {msg}", level.as_str().to_uppercase());
                if !fields.is_empty() {
                    for (k, v) in fields {
                        let rendered = match v {
                            Value::String(s) => s.clone(),
                            other => other.to_string(),
                        };
                        line.push_str(&format!(" {k}={rendered}"));
                    }
                }
                let _ = writeln!(stderr, "{line}");
            }
        }
    }

    pub fn info(&self, event: &str, msg: &str, fields: &[(&str, Value)]) {
        self.log(LogLevel::Info, event, msg, fields);
    }

    pub fn warn(&self, event: &str, msg: &str, fields: &[(&str, Value)]) {
        self.log(LogLevel::Warn, event, msg, fields);
    }

    pub fn error(&self, event: &str, msg: &str, fields: &[(&str, Value)]) {
        self.log(LogLevel::Error, event, msg, fields);
    }

    pub fn debug(&self, event: &str, msg: &str, fields: &[(&str, Value)]) {
        self.log(LogLevel::Debug, event, msg, fields);
    }
}
