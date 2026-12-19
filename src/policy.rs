//! The policy card (draft 02 §13; `docs/design/009-policy-card.md` in
//! getwtp/wayfarer): what this deployment does, assembled from the configuration
//! the relay enforces and never from prose.
//!
//! A read-only `GET /policy` on a listener of its own. No authentication and
//! nothing per-connection: the card is built once, at startup, and a request
//! cannot reach relay state. Every value carries its `source`, so "off" (a
//! choice) stays distinct from "unset" (the absence of one).

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::config::Config;

pub const SCHEMA: u64 = 1;
const SOFTWARE: &str = "posthouse";
const MAX_REQUEST: usize = 8 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Who runs this deployment and how long their own logs are kept. Absent
/// members are published as `unset`, never as a guess.
#[derive(Debug, Clone, Default)]
pub struct Declaration {
    pub operator: Operator,
    pub logging: Logging,
}

#[derive(Debug, Clone, Default)]
pub struct Operator {
    pub name: Option<String>,
    pub abuse: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Logging {
    pub destinations: Option<bool>,
}

/// Which policy values the operator configured, so the card can publish a
/// default as a default. A flag, a file and a programmatic `Config` are all
/// "configured" from the card's point of view; only the value and the
/// distinction matter to a reader.
#[derive(Debug, Clone, Default)]
pub struct Sources {
    pub ports: bool,
    pub udp_ports: bool,
    pub hosts: bool,
    pub private_ranges: bool,
    pub trusted_proxies: bool,
    pub ticket_keys: bool,
    pub ticket_deny: bool,
    pub connections_per_ip: bool,
    pub carriers_per_session: bool,
    pub streams_per_carrier: bool,
    pub stream_window_bytes: bool,
    pub session_window_bytes: bool,
    pub session_byte_limit: bool,
    pub session_grace_ms: bool,
    pub retained_streams: bool,
    pub retained_bytes: bool,
    pub datagrams: bool,
    pub logging_destinations: bool,
    /// §5: `--log-usage` and its directory. A boolean like the others: the card
    /// publishes a default as a default, and "on" for this one is never a default.
    pub log_usage: bool,
}

fn member(object: &Map<String, Value>, key: &str, owner: &str) -> Result<Option<String>, String> {
    match object.get(key) {
        None => Ok(None),
        Some(Value::String(text)) if text.trim().is_empty() => {
            Err(format!("policy file: {owner}.{key}: an empty string"))
        }
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(format!("policy file: {owner}.{key}: a string is required")),
    }
}

impl Declaration {
    /// A policy file is a declaration, not a second configuration: it carries
    /// only what the software cannot know. Unknown members are errors, because
    /// a typo here would publish a card that is not the deployment.
    pub fn parse(text: &str) -> Result<Self, String> {
        let parsed: Value =
            serde_json::from_str(text).map_err(|err| format!("policy file: not JSON: {err}"))?;
        let object = parsed
            .as_object()
            .ok_or_else(|| "policy file: not an object".to_string())?;
        for key in object.keys() {
            if key != "operator" && key != "logging" {
                return Err(format!("policy file: unknown key {key:?}"));
            }
        }

        let mut declaration = Self::default();
        if let Some(value) = object.get("operator") {
            let operator = value
                .as_object()
                .ok_or_else(|| "policy file: operator is not an object".to_string())?;
            for key in operator.keys() {
                if !["name", "abuse", "notes"].contains(&key.as_str()) {
                    return Err(format!("policy file: unknown operator key {key:?}"));
                }
            }
            declaration.operator = Operator {
                name: member(operator, "name", "operator")?,
                abuse: member(operator, "abuse", "operator")?,
                notes: member(operator, "notes", "operator")?,
            };
        }
        if let Some(value) = object.get("logging") {
            let logging = value
                .as_object()
                .ok_or_else(|| "policy file: logging is not an object".to_string())?;
            for key in logging.keys() {
                // §5: retention is no longer a declaration. The relay prunes at
                // `usage_log::RETENTION_DAYS` and publishes that number, so a file
                // that still names a retention is refused at startup rather than
                // accepted and outvoted — the same rule as any other flag this
                // version cannot enforce.
                if key == "retention" {
                    return Err(format!(
                        "policy file: logging.retention is enforced by the relay now ({} when --log-usage is on), not declared; remove the key",
                        crate::usage_log::label()
                    ));
                }
                if key != "destinations" {
                    return Err(format!("policy file: unknown logging key {key:?}"));
                }
            }
            let destinations = match logging.get("destinations") {
                None => None,
                Some(Value::String(text)) if text == "on" => Some(true),
                Some(Value::String(text)) if text == "off" => Some(false),
                Some(_) => {
                    return Err("policy file: logging.destinations is \"on\" or \"off\"".to_string())
                }
            };
            declaration.logging = Logging { destinations };
        }
        Ok(declaration)
    }
}

/// The card as JSON and as the page a browser reads. Both are built once.
pub struct PolicyCard {
    json: Value,
    json_text: String,
    html: String,
}

impl PolicyCard {
    pub fn build(cfg: &Config) -> Self {
        let value = card(cfg);
        let json_text = format!(
            "{}\n",
            serde_json::to_string_pretty(&value).expect("a card is serialisable")
        );
        let html = render_html(&value);
        Self {
            json: value,
            json_text,
            html,
        }
    }

    pub fn json(&self) -> &Value {
        &self.json
    }

    pub fn json_text(&self) -> &str {
        &self.json_text
    }

    pub fn html(&self) -> &str {
        &self.html
    }
}

fn source(configured: bool) -> &'static str {
    if configured {
        "configured"
    } else {
        "default"
    }
}

fn number(value: impl Into<u64>, configured: bool) -> Value {
    json!({ "value": value.into(), "source": source(configured) })
}

fn declared(value: &Option<String>) -> Value {
    match value {
        Some(text) => json!({ "value": text, "source": "configured" }),
        None => json!({ "value": "unset", "source": "unset" }),
    }
}

fn port_list(ports: &Option<Vec<u16>>, configured: bool, off: bool) -> Value {
    if off {
        return json!({ "policy": "off", "allowed": Value::Null, "source": source(configured) });
    }
    match ports {
        Some(list) => json!({ "policy": "list", "allowed": list, "source": source(configured) }),
        None => json!({ "policy": "any", "allowed": Value::Null, "source": source(configured) }),
    }
}

/// §1's class table, or `null` where this relay verifies no ticket: the names
/// are what a ticket carries and the numbers are the relay's, and a table this
/// binary would not enforce is not published.
fn class_table(cfg: &Config) -> Value {
    if cfg.tickets.is_empty() {
        return Value::Null;
    }
    let mut classes = Map::new();
    for class in crate::config::QUOTA_CLASSES {
        classes.insert(
            class.name.to_string(),
            json!({
                "carriers_per_account": class.carriers,
                "streams_per_carrier": class.streams,
                "session_bytes": class.session_bytes,
            }),
        );
    }
    Value::Object(classes)
}

fn card(cfg: &Config) -> Value {
    let sources = &cfg.sources;
    let allow = match cfg.hosts.allow_entries() {
        Some(list) => json!(list),
        None => Value::Null,
    };
    let session_byte_limit = if cfg.session_byte_limit == 0 {
        json!({ "value": "off", "source": source(sources.session_byte_limit) })
    } else {
        number(cfg.session_byte_limit, sources.session_byte_limit)
    };
    // No datagram carrier means no UDP, whatever the size cap says: the
    // WebTransport endpoint is where `carrier = 4` really exists.
    let datagrams_off = !cfg.webtransport || cfg.max_datagram == 0;
    let datagram_limits = if datagrams_off {
        Value::Null
    } else {
        json!({
            "max_datagram_bytes": number(cfg.max_datagram, sources.datagrams),
            "associations_per_session": number(cfg.max_udp_associations as u64, sources.datagrams),
            "in_rate_per_s": number(cfg.udp_in_rate, sources.datagrams),
            "in_burst": number(cfg.udp_in_burst, sources.datagrams),
            "session_rate_per_s": number(cfg.udp_session_rate, sources.datagrams),
            "session_burst": number(cfg.udp_session_burst, sources.datagrams),
            "out_rate_per_s": number(cfg.udp_out_rate, sources.datagrams),
            "out_burst": number(cfg.udp_out_burst, sources.datagrams),
            "idle_timeout_ms": number(cfg.udp_idle_timeout.as_millis() as u64, sources.datagrams),
        })
    };
    let destinations = json!({
        "value": if cfg.log_destinations { "on" } else { "off" },
        "source": source(sources.logging_destinations),
    });
    // §5: the retention is the one the pruner enforces, published from that
    // constant — never from a file, because a number a file can name is a number
    // no code deletes at. `none` is the honest answer for a relay whose line is
    // off: nothing is written, so nothing is kept.
    let usage_log = json!({
        "value": if cfg.usage_log.is_some() { "on" } else { "off" },
        "source": source(sources.log_usage),
        "dir": match &cfg.usage_log_dir {
            Some(dir) => json!(dir),
            None => Value::Null,
        },
    });
    let log_retention = if cfg.usage_log.is_some() {
        json!({ "value": crate::usage_log::label(), "source": "enforced" })
    } else {
        json!({ "value": "none", "source": source(sources.log_usage) })
    };

    json!({
        "schema": SCHEMA,
        "relay": {
            "software": SOFTWARE,
            "version": env!("CARGO_PKG_VERSION"),
            "commit": option_env!("POSTHOUSE_COMMIT").unwrap_or("unset"),
        },
        "ports": {
            "tcp": port_list(&cfg.allow_ports, sources.ports, false),
            "udp": port_list(&cfg.udp_ports, sources.udp_ports, datagrams_off),
        },
        "hosts": {
            "policy": if cfg.hosts.is_open() { "open" } else { "allowlist" },
            "allow": allow,
            "deny": json!(cfg.hosts.deny_entries()),
            "source": source(sources.hosts),
        },
        "private_ranges": {
            "policy": if cfg.allow_private { "allowed" } else { "refused" },
            "source": source(sources.private_ranges),
        },
        // §0: what a per-address limit on this deployment actually counts. A
        // relay behind a proxy without a trust list counts the proxy, and says
        // so here rather than leaving it to be inferred from the caps.
        "client_address": {
            "policy": if cfg.trusted_proxies.is_empty() {
                "peer"
            } else {
                "trusted-proxy"
            },
            "trusted": cfg
                .trusted_proxies
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            "header": if cfg.trusted_proxies.is_empty() {
                Value::Null
            } else {
                json!(crate::client::FORWARDED)
            },
            "source": source(sources.trusted_proxies),
        },
        // §1: what this binary verifies, and the numbers each class name stands
        // for. `off` is a relay that never reads the token field; a class table
        // is published only where verification is on, because a table nobody
        // enforces reads as a promise.
        "tickets": {
            "verify": if cfg.tickets.is_empty() { "off" } else { "on" },
            "keys": json!(cfg.tickets.kids()),
            "classes": class_table(cfg),
            // §4: whether a suspension can reach this relay at all. A relay with
            // no deny file admits every ticket the front mints; one with a file
            // refuses a listed account at admission. The count is deliberately
            // absent: the card is built once, the file changes without a
            // restart, and a number frozen at startup would be a published
            // figure nothing enforces.
            "deny": {
                "policy": if cfg.deny.is_some() { "file" } else { "off" },
                "source": source(sources.ticket_deny),
            },
            "source": source(sources.ticket_keys),
        },
        "limits": {
            "connections_per_ip": number(cfg.max_connections_per_ip as u64, sources.connections_per_ip),
            "carriers_per_session": number(cfg.max_carriers_per_session as u64, sources.carriers_per_session),
            "streams_per_carrier": number(cfg.max_streams, sources.streams_per_carrier),
            "stream_window_bytes": number(cfg.init_stream_window, sources.stream_window_bytes),
            "session_window_bytes": number(cfg.init_session_window, sources.session_window_bytes),
            "session_byte_limit": session_byte_limit,
        },
        "datagrams": {
            "policy": if datagrams_off { "off" } else { "on" },
            "source": source(sources.datagrams),
            "limits": datagram_limits,
        },
        "retention": {
            "session_grace_ms": number(cfg.session_grace.as_millis() as u64, sources.session_grace_ms),
            "retained_streams": number(cfg.retained_streams as u64, sources.retained_streams),
            // The effective cap: a number above what the windows could hold cannot bind.
            "retained_bytes": number(cfg.retained_byte_cap() as u64, sources.retained_bytes),
        },
        "logging": {
            "destinations": destinations,
            "usage": usage_log,
            "retention": log_retention,
        },
        "operator": {
            "name": declared(&cfg.declaration.operator.name),
            "abuse": declared(&cfg.declaration.operator.abuse),
            "notes": declared(&cfg.declaration.operator.notes),
        },
    })
}

fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn text(entry: &Value) -> String {
    match entry.get("value") {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number.to_string(),
        _ => String::new(),
    }
}

fn shown(entry: &Value) -> String {
    let value = text(entry);
    if value == "unset" {
        return "<b>unset</b>".to_string();
    }
    let mut out = esc(&value);
    if entry.get("source").and_then(Value::as_str) == Some("default") {
        out.push_str(" <span class=\"default\">(default)</span>");
    }
    out
}

fn row(name: &str, value: &str) -> String {
    format!("<tr><th>{}</th><td>{value}</td></tr>\n", esc(name))
}

fn names(value: &Value) -> String {
    match value {
        Value::Null => "<b>open proxy</b> — any public host on an allowed port".to_string(),
        Value::Array(items) if items.is_empty() => "<b>none</b>".to_string(),
        Value::Array(items) => items
            .iter()
            .map(|item| esc(item.as_str().unwrap_or("")))
            .collect::<Vec<_>>()
            .join("<br>"),
        _ => "<b>unset</b>".to_string(),
    }
}

/// What a per-address limit counts on this deployment: the peer, or the address
/// a named proxy forwards. A reader who is told only the caps cannot tell the two
/// apart, and on a proxied relay they are not the same number.
fn client_address(entry: &Value) -> String {
    match entry["policy"].as_str() {
        Some("trusted-proxy") => format!(
            "forwarded by {} — read from <code>{}</code>",
            names(&entry["trusted"]),
            esc(entry["header"].as_str().unwrap_or("")),
        ),
        _ => "<b>the peer</b> — one address, and behind a proxy that is the proxy".to_string(),
    }
}

fn render_html(card: &Value) -> String {
    let relay = &card["relay"];
    let tcp = &card["ports"]["tcp"];
    let udp = &card["ports"]["udp"];
    let hosts = &card["hosts"];
    let limits = &card["limits"];
    let retention = &card["retention"];
    let logging = &card["logging"];
    let operator = &card["operator"];

    let tcp_value = match tcp["policy"].as_str() {
        Some("any") => "<b>any port</b>".to_string(),
        _ => names(&tcp["allowed"]),
    };
    let udp_value = match udp["policy"].as_str() {
        Some("off") => "off — this deployment carries no UDP".to_string(),
        Some("any") => "<b>any port</b>".to_string(),
        _ => names(&udp["allowed"]),
    };
    let host_value = if hosts["policy"].as_str() == Some("open") {
        "<b>open proxy</b> — any public host on an allowed port".to_string()
    } else {
        names(&hosts["allow"])
    };
    let session_quota = if limits["session_byte_limit"]["value"] == "off" {
        "<b>off</b>".to_string()
    } else {
        format!("{} bytes", shown(&limits["session_byte_limit"]))
    };
    let datagrams = if card["datagrams"]["policy"].as_str() == Some("off") {
        "off — this deployment carries no UDP".to_string()
    } else {
        format!(
            "on — up to {} bytes per datagram, {} associations per session",
            shown(&card["datagrams"]["limits"]["max_datagram_bytes"]),
            shown(&card["datagrams"]["limits"]["associations_per_session"])
        )
    };
    let logging_on = logging["destinations"]["value"] == "on";
    let usage_on = logging["usage"]["value"] == "on";
    let usage_value = if usage_on {
        format!(
            "<b>on</b> — one line per connection: the time, the account, the destination, bytes in each direction and the result, in <code>{}</code>",
            esc(logging["usage"]["dir"].as_str().unwrap_or(""))
        )
    } else {
        "<b>off</b> — no line is written and nothing about a connection is kept".to_string()
    };
    let retention_value = if usage_on {
        format!(
            "<b>{}</b>, pruned daily by the relay — a file past the window is deleted, not kept and not archived",
            esc(&shown(&logging["retention"]))
        )
    } else {
        format!("<b>{}</b>", esc(&shown(&logging["retention"])))
    };
    let tickets = &card["tickets"];
    let ticket_value = if tickets["verify"].as_str() == Some("on") {
        format!(
            "<b>on</b> — an account ticket signed with {}",
            names(&tickets["keys"])
        )
    } else {
        "<b>off</b> — the HELLO token field is not read; every session is unauthenticated"
            .to_string()
    };
    let deny_value = if tickets["deny"]["policy"].as_str() == Some("file") {
        // §4 as measured (WAYF-212): a refusal is checked when a credential is
        // presented, not per tick, and a live session is not cut. This row said
        // "ends at its ticket's expiry" until that measurement; a card that
        // described a stronger guarantee than the code keeps is the failure this
        // section exists to prevent.
        "<b>enforced</b> — an account on this relay's deny list is refused at admission; a session already running keeps working until its session byte quota or its          carrier ends"
            .to_string()
    } else {
        "<b>off</b> — no deny list is read; every ticket this relay can verify is admitted"
            .to_string()
    };
    let classes = match tickets["classes"].as_object() {
        None => "not enforced".to_string(),
        Some(classes) => classes
            .iter()
            .map(|(name, numbers)| {
                format!(
                    "<b>{}</b>: {} carriers per account, {} streams per carrier, {} bytes per session",
                    esc(name),
                    shown(&numbers["carriers_per_account"]),
                    shown(&numbers["streams_per_carrier"]),
                    shown(&numbers["session_bytes"]),
                )
            })
            .collect::<Vec<_>>()
            .join("<br>"),
    };

    let mut html = String::new();
    let _ = write!(
        html,
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>Policy card — {} {}</title>\n\
         <style>\n\
         :root {{ color-scheme: light dark; }}\n\
         body {{ font: 16px/1.5 system-ui, sans-serif; max-width: 46rem; margin: 2rem auto; padding: 0 1rem; }}\n\
         h1 {{ font-size: 1.4rem; margin-bottom: 0.2rem; }}\n\
         p.lede {{ color: #666; margin-top: 0; }}\n\
         table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}\n\
         th, td {{ text-align: left; vertical-align: top; padding: 0.35rem 0.6rem; border-top: 1px solid #9993; }}\n\
         th {{ width: 38%; font-weight: 600; }}\n\
         .default {{ color: #777; font-size: 0.9em; }}\n\
         h2 {{ font-size: 1.05rem; margin-top: 1.8rem; }}\n\
         footer {{ color: #666; font-size: 0.9rem; margin-top: 2rem; border-top: 1px solid #9993; padding-top: 1rem; }}\n\
         </style>\n</head>\n<body>\n<h1>Policy card</h1>\n\
         <p class=\"lede\">{} {}, built from <code>{}</code>. Generated from this relay's \
         configuration; it holds nothing about any connection.</p>\n",
        esc(relay["software"].as_str().unwrap_or("")),
        esc(relay["version"].as_str().unwrap_or("")),
        esc(relay["software"].as_str().unwrap_or("")),
        esc(relay["version"].as_str().unwrap_or("")),
        esc(relay["commit"].as_str().unwrap_or("")),
    );
    html.push_str("<h2>What it serves</h2>\n<table>\n");
    html.push_str(&row("TCP ports", &tcp_value));
    html.push_str(&row("UDP ports", &udp_value));
    html.push_str(&row("Destination names", &host_value));
    html.push_str(&row("Refused names", &names(&hosts["deny"])));
    html.push_str(&row(
        "Private ranges",
        card["private_ranges"]["policy"].as_str().unwrap_or(""),
    ));
    html.push_str(&row(
        "Client address",
        &client_address(&card["client_address"]),
    ));
    html.push_str("</table>\n<h2>Limits</h2>\n<table>\n");
    html.push_str(&row(
        "Connections per source address",
        &shown(&limits["connections_per_ip"]),
    ));
    html.push_str(&row(
        "Carriers per session",
        &shown(&limits["carriers_per_session"]),
    ));
    html.push_str(&row(
        "Streams per carrier",
        &shown(&limits["streams_per_carrier"]),
    ));
    html.push_str(&row(
        "Stream window",
        &format!("{} bytes", shown(&limits["stream_window_bytes"])),
    ));
    html.push_str(&row(
        "Session window",
        &format!("{} bytes", shown(&limits["session_window_bytes"])),
    ));
    html.push_str(&row("Session byte quota", &session_quota));
    html.push_str(&row("Account tickets", &ticket_value));
    html.push_str(&row("Suspended accounts", &deny_value));
    html.push_str(&row("Quota classes", &classes));
    html.push_str("</table>\n<h2>Datagrams</h2>\n<table>\n");
    html.push_str(&row("UDP associations", &datagrams));
    html.push_str("</table>\n<h2>What a resume keeps</h2>\n<table>\n");
    html.push_str(&row(
        "Session grace",
        &format!("{} ms", shown(&retention["session_grace_ms"])),
    ));
    html.push_str(&row(
        "Retained streams",
        &shown(&retention["retained_streams"]),
    ));
    html.push_str(&row(
        "Retained bytes",
        &format!("{} bytes", shown(&retention["retained_bytes"])),
    ));
    html.push_str("</table>\n<h2>Logging</h2>\n<table>\n");
    html.push_str(&row(
        "Refused destinations",
        if logging_on {
            "<b>on</b> — the name, port and refusing list, to stderr"
        } else {
            "<b>off</b> — nothing is written"
        },
    ));
    html.push_str(&row("Usage line", &usage_value));
    html.push_str(&row("Retention", &retention_value));
    html.push_str("</table>\n<h2>Operator</h2>\n<table>\n");
    html.push_str(&row("Name", &shown(&operator["name"])));
    html.push_str(&row("Abuse", &shown(&operator["abuse"])));
    html.push_str(&row("Notes", &shown(&operator["notes"])));
    html.push_str(
        "</table>\n<footer>\nRead-only and unauthenticated by design. \"unset\" means the \
         operator has not said; \"off\" means they chose nothing. The same document is at this \
         path as JSON.\n</footer>\n</body>\n</html>\n",
    );
    html
}

fn parse_request(request: &str) -> (&str, &str, &str) {
    let mut lines = request.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let path = target.split('?').next().unwrap_or("");
    let mut accept = "";
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("accept") {
                accept = value.trim();
                break;
            }
        }
    }
    (method, path, accept)
}

async fn read_request(socket: &mut TcpStream) -> Option<String> {
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + REQUEST_TIMEOUT;
    loop {
        if buffer.len() >= MAX_REQUEST {
            return None;
        }
        match tokio::time::timeout_at(deadline, socket.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return None,
            Ok(Ok(read)) => buffer.extend_from_slice(&chunk[..read]),
        }
        if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    Some(String::from_utf8_lossy(&buffer).into_owned())
}

async fn answer(mut socket: TcpStream, card: &PolicyCard) {
    let Some(request) = read_request(&mut socket).await else {
        return;
    };
    let (method, path, accept) = parse_request(&request);
    let head = method == "HEAD";
    let accept = accept.to_ascii_lowercase();
    let wants_html = accept.contains("text/html") && !accept.contains("application/json");

    let (status, reason, content_type, extra, body) = if path != "/policy" {
        (
            404,
            "Not Found",
            "text/plain; charset=utf-8",
            "",
            "not found\n",
        )
    } else if method != "GET" && !head {
        (
            405,
            "Method Not Allowed",
            "text/plain; charset=utf-8",
            "allow: GET, HEAD\r\n",
            "method not allowed\n",
        )
    } else if wants_html {
        (200, "OK", "text/html; charset=utf-8", "", card.html())
    } else {
        (
            200,
            "OK",
            "application/json; charset=utf-8",
            "",
            card.json_text(),
        )
    };

    let header = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\n\
         cache-control: no-store\r\naccess-control-allow-origin: *\r\n\
         x-content-type-options: nosniff\r\nconnection: close\r\n{extra}\r\n",
        body.len()
    );
    let _ = socket.write_all(header.as_bytes()).await;
    if !head {
        let _ = socket.write_all(body.as_bytes()).await;
    }
    let _ = socket.shutdown().await;
}

/// Serves the card until the process ends. The listener is bound by the caller
/// before the relay starts: failing to bind is a startup failure, never a
/// silently missing card.
pub async fn serve(listener: TcpListener, card: Arc<PolicyCard>) {
    loop {
        let Ok((socket, _)) = listener.accept().await else {
            continue;
        };
        let card = Arc::clone(&card);
        tokio::spawn(async move { answer(socket, &card).await });
    }
}
