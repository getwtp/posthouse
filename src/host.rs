//! The destination-name policy: which hosts a `CONNECT` may ask for (draft 02
//! §6.3, §13).
//!
//! Judged on the name as asked, before the name is resolved and before any
//! socket exists, so an `ip` option cannot carry a stream to a host this policy
//! refused. The lists are the relay's own choice and are never negotiated; the
//! wire sees only the `RESET`/`BLOCKED_BY_POLICY` a refusal becomes.
//!
//! A relay with no allowlist is today's relay: any public host on an allowed
//! port. That is an open proxy, and it is what a demo runs.

use std::net::IpAddr;

/// One entry, normalised: lower case, no trailing dot, and whether it was
/// written `*.name` — at least one label in front, never the apex itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    name: String,
    wildcard: bool,
}

impl Rule {
    /// An entry an operator wrote. Anything the parser does not understand is an
    /// error and not a skipped line: a policy typo that starts the relay with a
    /// wider list than the operator asked for is worse than not starting.
    pub fn parse(entry: &str) -> Result<Self, String> {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err("an empty entry".to_string());
        }
        let (wildcard, rest) = match entry.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, entry),
        };
        if rest.contains('*') {
            return Err(format!("{entry}: `*` is only allowed as a leading `*.`"));
        }
        let name = rest.strip_suffix('.').unwrap_or(rest).to_ascii_lowercase();
        if name.is_empty() || name.starts_with('.') || name.contains("..") {
            return Err(format!("{entry}: not a name"));
        }
        // An address is not a name, and an allowlist matches names: an entry
        // that could never match is a policy the operator did not intend.
        if name.parse::<IpAddr>().is_ok() {
            return Err(format!("{entry}: an address, not a name"));
        }
        for ch in name.chars() {
            if !(ch.is_ascii_alphanumeric() || ch == '-' || ch == '.' || ch == '_') {
                return Err(format!(
                    "{entry}: {ch:?} is not a name character (write an international name in punycode)"
                ));
            }
        }
        Ok(Self { name, wildcard })
    }

    /// A suffix on a label boundary: `example.com` admits `example.com` and
    /// `sub.example.com`, never `notexample.com`.
    pub fn matches(&self, name: &str) -> bool {
        match name.strip_suffix(self.name.as_str()) {
            Some("") => !self.wildcard,
            Some(tail) => tail.ends_with('.'),
            None => false,
        }
    }

    /// The entry as it was written, for the published card.
    pub fn text(&self) -> String {
        match self.wildcard {
            true => format!("*.{}", self.name),
            false => self.name.clone(),
        }
    }
}

/// Which list refused a name, and so what the client's `reason` and the relay's
/// log line say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Denied,
    NotAllowed,
}

impl Refusal {
    pub fn policy(self) -> &'static str {
        match self {
            Refusal::Denied => "deny-hosts",
            Refusal::NotAllowed => "allow-hosts",
        }
    }

    /// The `reason` the stream's `RESET` carries (§6.4): the list that refused
    /// it, so a client can tell this from a port or an egress refusal.
    pub fn reason(self) -> &'static str {
        match self {
            Refusal::Denied => "blocked by deny-hosts",
            Refusal::NotAllowed => "host not in allow-hosts",
        }
    }
}

/// The allowlist and the denylist. The denylist wins wherever both match, so a
/// destination an operator blocked can never be reached by also being allowed.
#[derive(Debug, Clone, Default)]
pub struct HostPolicy {
    /// `None` is no allowlist: any public host on an allowed port.
    allow: Option<Vec<Rule>>,
    deny: Vec<Rule>,
}

impl HostPolicy {
    pub fn new(allow: &[String], deny: &[String]) -> Result<Self, String> {
        let deny = deny
            .iter()
            .map(|entry| Rule::parse(entry))
            .collect::<Result<Vec<_>, _>>()?;
        let allow = if allow.is_empty() {
            None
        } else {
            Some(
                allow
                    .iter()
                    .map(|entry| Rule::parse(entry))
                    .collect::<Result<Vec<_>, _>>()?,
            )
        };
        Ok(Self { allow, deny })
    }

    /// No allowlist. Said out loud at startup, because an operator who forgot
    /// the flag is running an open proxy.
    pub fn is_open(&self) -> bool {
        self.allow.is_none()
    }

    pub fn deny_len(&self) -> usize {
        self.deny.len()
    }

    pub fn allow_len(&self) -> usize {
        self.allow.as_ref().map_or(0, Vec::len)
    }

    /// The rules as the operator wrote them, for the policy card: names in
    /// order, with a leading `*.` kept. `None` is no allowlist.
    pub fn allow_entries(&self) -> Option<Vec<String>> {
        self.allow
            .as_ref()
            .map(|rules| rules.iter().map(Rule::text).collect())
    }

    pub fn deny_entries(&self) -> Vec<String> {
        self.deny.iter().map(Rule::text).collect()
    }

    /// Whether this `CONNECT`'s host may be dialled. An allowlist admits the
    /// names it matches and nothing else, so a `CONNECT` that names an address
    /// literal is refused while one is configured — there is no name to match.
    pub fn judge(&self, host: &str) -> Result<(), Refusal> {
        let name = canonical(host);
        if let Some(name) = &name {
            if self.deny.iter().any(|rule| rule.matches(name)) {
                return Err(Refusal::Denied);
            }
        }
        match &self.allow {
            None => Ok(()),
            Some(rules) => match &name {
                Some(name) if rules.iter().any(|rule| rule.matches(name)) => Ok(()),
                _ => Err(Refusal::NotAllowed),
            },
        }
    }
}

/// The name as a rule sees it: case-folded, one trailing dot tolerated. `None`
/// when the host is empty or is an address rather than a name.
fn canonical(host: &str) -> Option<String> {
    let name = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    if name.is_empty() || name.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(name)
}

/// The one line a refusal writes: the name as asked, the port and the list.
///
/// The name is escaped and capped because it is the client's bytes: a newline
/// in a `CONNECT` host would otherwise let a peer forge log lines. A relay may
/// record the destination it refused — it is the one thing the relay knows and
/// the operator needs; it never records anything it forwards.
pub fn refusal_line(host: &str, port: u16, refusal: Refusal) -> String {
    format!(
        "posthouse refused host=\"{}\" port={port} policy={}",
        escaped(host),
        refusal.policy()
    )
}

fn escaped(host: &str) -> String {
    const CAP: usize = 96;
    let mut out = String::new();
    for (n, ch) in host.chars().enumerate() {
        if n == CAP {
            out.push_str("...");
            break;
        }
        match ch {
            '"' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            c if c.is_ascii_graphic() => out.push(c),
            c => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
        }
    }
    out
}

/// Splits an operator's list: one entry per line, commas allowed between them,
/// `#` starts a comment. A list copied out of a config file works unchanged.
pub fn split_list(text: &str) -> Vec<String> {
    text.lines()
        .map(|line| line.split('#').next().unwrap_or(""))
        .flat_map(|line| line.split(','))
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(str::to_string)
        .collect()
}
