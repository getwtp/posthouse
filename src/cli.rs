//! The command line: one table of flags, and nothing accepted that is not in it.
//!
//! A relay started from a command line the operator did not mean is a deployment
//! that is not the one they described, and `--allow-hosts` mistyped as
//! `--allow-host` is an open proxy that looks configured. So the shape of the
//! command line is decided before anything binds: an unknown flag, a flag with no
//! value, a value on a flag that takes none, a repeated flag and a bare argument
//! all stop the relay with exit 2, and a value that does not parse is no
//! different from an unknown flag — it names the flag it broke.
//!
//! Reading a value back is therefore infallible: a flag that parsed is the only
//! one a getter can find, so there is no second, silent parse to disagree with
//! this one.

use std::fmt;
use std::net::SocketAddr;

use crate::client::Net;

/// What a flag accepts. This is the whole vocabulary of the command line.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// `--name` alone; it turns something on and takes no value.
    Bool,
    /// `--name=on|off`.
    Switch,
    /// `--name=LIST`, a comma-separated list of names.
    List,
    /// `--name=FILE`, a path.
    File,
    /// `--name=N`, a decimal number that fits the type named here.
    U16,
    U32,
    U64,
    Usize,
    /// `--name=any` or `--name=443,80`.
    Ports,
    /// `--name=ADDR`, an address literal; the ports are the flags' own.
    Addr,
    /// `--name=ADDR|ADDR/BITS`, an address or a block. Repeatable: a trust
    /// list is a set, and one deployment can sit behind more than one proxy.
    AddrNet,
    /// `--name=URL`, an http:// or https:// endpoint.
    Url,
    /// `--name=KID:PATH`, a key name and the file its bytes are in. Repeatable:
    /// two keys at once is how a rotation is a deploy rather than a flag day.
    KeyFile,
}

impl Kind {
    /// What a bad value for this kind was expected to be, for the message.
    fn expected(self) -> &'static str {
        match self {
            Kind::Bool => "nothing: it takes no value",
            Kind::Switch => "on or off",
            Kind::List => "a list of names",
            Kind::File => "a path",
            Kind::U16 => "a number between 0 and 65535",
            Kind::U32 | Kind::U64 | Kind::Usize => "a whole number",
            Kind::Ports => "any, or a comma-separated list of port numbers",
            Kind::Url => "an http:// or https:// URL",
            Kind::Addr => "an IPv4 or IPv6 address",
            Kind::AddrNet => "an address or address/prefix, e.g. 10.60.1.2 or 10.60.0.0/16",
            Kind::KeyFile => "a kid and a file path, e.g. k1:/etc/posthouse/ticket.key",
        }
    }

    /// Whether the flag may be given more than once and mean a set. Every other
    /// flag given twice is a mistake (§ the module docs), so this is opt-in.
    fn repeatable(self) -> bool {
        matches!(self, Kind::AddrNet | Kind::KeyFile)
    }

    /// The spelling shown in the usage list.
    fn spec(self, name: &str) -> String {
        match self {
            Kind::Bool => format!("--{name}"),
            Kind::Switch => format!("--{name}=on|off"),
            Kind::List => format!("--{name}=LIST"),
            Kind::File => format!("--{name}=FILE"),
            Kind::Ports => format!("--{name}=any|PORT,..."),
            Kind::Url => format!("--{name}=URL"),
            Kind::Addr => format!("--{name}=ADDR"),
            Kind::AddrNet => format!("--{name}=ADDR[/BITS]"),
            Kind::KeyFile => format!("--{name}=KID:FILE"),
            _ => format!("--{name}=N"),
        }
    }
}

struct Flag {
    name: &'static str,
    kind: Kind,
    help: &'static str,
}

/// Every flag this relay knows. A token that is not here stops the relay.
const FLAGS: &[Flag] = &[
    Flag {
        name: "port",
        kind: Kind::U16,
        help: "WebSocket port; 0 picks a free one (default 8081)",
    },
    Flag {
        name: "host",
        kind: Kind::Addr,
        help: "address every listener binds (default 127.0.0.1)",
    },
    Flag {
        name: "allow-private",
        kind: Kind::Bool,
        help: "dial loopback and private ranges too: harness use, never public",
    },
    Flag {
        name: "ports",
        kind: Kind::Ports,
        help: "destination ports a CONNECT may name; any removes the gate (default 443,80)",
    },
    Flag {
        name: "allow-hosts",
        kind: Kind::List,
        help: "destination names this relay serves; any is an open proxy",
    },
    Flag {
        name: "allow-hosts-file",
        kind: Kind::File,
        help: "the same allowlist, one entry per line",
    },
    Flag {
        name: "deny-hosts",
        kind: Kind::List,
        help: "destination names this relay refuses",
    },
    Flag {
        name: "deny-hosts-file",
        kind: Kind::File,
        help: "the same denylist, one entry per line",
    },
    Flag {
        name: "max-streams",
        kind: Kind::U32,
        help: "streams one carrier may hold at once",
    },
    Flag {
        name: "idle-ms",
        kind: Kind::U64,
        help: "silent carrier lifetime before close",
    },
    Flag {
        name: "grace-ms",
        kind: Kind::U64,
        help: "how long a session outlives its last carrier",
    },
    Flag {
        name: "session-resume",
        kind: Kind::Switch,
        help: "keep a session across carriers; off disables it (default on)",
    },
    Flag {
        name: "stream-resume",
        kind: Kind::Switch,
        help: "keep stream offsets and a replay buffer; off disables it (default on)",
    },
    Flag {
        name: "retained-streams",
        kind: Kind::Usize,
        help: "streams one session may keep for a resume",
    },
    Flag {
        name: "retained-bytes",
        kind: Kind::Usize,
        help: "bytes one session may keep for a resume",
    },
    Flag {
        name: "max-conn-per-ip",
        kind: Kind::Usize,
        help: "live carriers one source address may hold",
    },
    Flag {
        name: "max-sessions",
        kind: Kind::Usize,
        help: "live sessions the relay will hold",
    },
    Flag {
        name: "trusted-proxy",
        kind: Kind::AddrNet,
        help: "peer whose forwarded client address is believed; repeatable (default none)",
    },
    Flag {
        name: "ticket-key",
        kind: Kind::KeyFile,
        help: "account-ticket key as KID:FILE, 0600; repeatable (default none)",
    },
    Flag {
        name: "deny-file",
        kind: Kind::File,
        help: "account ids refused at admission, one per line; re-read when it changes",
    },
    Flag {
        name: "session-byte-limit",
        kind: Kind::U64,
        help: "bytes one session without a ticket may move inbound; 0 is off (default 0)",
    },
    Flag {
        name: "usage-url",
        kind: Kind::Url,
        help: "where the signed 60 s usage rollup is posted, e.g. https://front/api/usage",
    },
    Flag {
        name: "udp-ports",
        kind: Kind::Ports,
        help: "ports a UDP association may target; any removes the gate",
    },
    Flag {
        name: "max-datagram",
        kind: Kind::U16,
        help: "largest DATAGRAM payload accepted; 0 turns UDP off",
    },
    Flag {
        name: "max-udp",
        kind: Kind::Usize,
        help: "live UDP associations one session may hold",
    },
    Flag {
        name: "udp-rate",
        kind: Kind::U32,
        help: "datagrams/s one association may send the relay",
    },
    Flag {
        name: "udp-session-rate",
        kind: Kind::U32,
        help: "datagrams/s one session may send the relay",
    },
    Flag {
        name: "udp-out-rate",
        kind: Kind::U32,
        help: "datagrams/s the relay sends one association",
    },
    Flag {
        name: "udp-idle-ms",
        kind: Kind::U64,
        help: "silent association lifetime",
    },
    Flag {
        name: "threads",
        kind: Kind::Usize,
        help: "runtime worker threads; 0 lets tokio decide",
    },
    Flag {
        name: "wt-port",
        kind: Kind::U16,
        help: "serve WebTransport on this UDP port too; 0 picks a free one",
    },
    Flag {
        name: "wt-cert",
        kind: Kind::File,
        help: "PEM certificate for WebTransport, with --wt-key",
    },
    Flag {
        name: "wt-key",
        kind: Kind::File,
        help: "PEM key for WebTransport, with --wt-cert",
    },
    Flag {
        name: "policy-port",
        kind: Kind::U16,
        help: "publish the policy card at GET /policy on this port",
    },
    Flag {
        name: "policy-host",
        kind: Kind::Addr,
        help: "address the policy card binds (default 127.0.0.1)",
    },
    Flag {
        name: "policy-file",
        kind: Kind::File,
        help: "operator, abuse address and log retention for the card",
    },
    Flag {
        name: "log-destinations",
        kind: Kind::Switch,
        help: "one line per refused destination (default on)",
    },
    Flag {
        name: "log-usage",
        kind: Kind::Bool,
        help: "one line per connection, kept for 30 days (default off)",
    },
    Flag {
        name: "usage-log-dir",
        kind: Kind::File,
        help: "where --log-usage keeps its daily files",
    },
];

/// Why a command line was refused. `Help` is the one answer that is not a
/// refusal: it exits 0.
#[derive(Debug, PartialEq)]
pub enum Failure {
    Help,
    Unknown(String),
    Positional(String),
    MissingValue(&'static str),
    UnexpectedValue(&'static str),
    Duplicate(&'static str),
    BadValue {
        flag: &'static str,
        value: String,
        expected: &'static str,
    },
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::Help => write!(f, "help"),
            Failure::Unknown(name) => write!(
                f,
                "unknown flag --{name}: this relay never ignores an argument it does not \
                 know, because --allow-host for --allow-hosts would start an open proxy"
            ),
            Failure::Positional(arg) => write!(
                f,
                "unexpected argument '{arg}': every argument is --flag or --flag=value"
            ),
            Failure::MissingValue(flag) => {
                write!(f, "--{flag} needs a value: write --{flag}=VALUE")
            }
            Failure::UnexpectedValue(flag) => {
                write!(f, "--{flag} takes no value: write --{flag} alone")
            }
            Failure::Duplicate(flag) => write!(f, "--{flag} given more than once"),
            Failure::BadValue {
                flag,
                value,
                expected,
            } => write!(f, "--{flag}={value}: expected {expected}"),
        }
    }
}

/// The usage list, printed on `--help` (exit 0) and after a refusal (exit 2).
pub fn usage() -> String {
    let mut out = String::from(
        "posthouse — the Wayfarer relay\n\
         \n\
         Usage: posthouse [--flag=value ...]\n\
         \n\
         Every flag is --flag=value except --allow-private. An argument that is not\n\
         one of the flags below, and a value that does not parse, stop the relay with\n\
         exit 2 before a socket is bound: a deployment that is not the one described\n\
         is worse than no deployment.\n\n",
    );
    for flag in FLAGS {
        out.push_str(&format!(
            "  {:<30} {}\n",
            flag.kind.spec(flag.name),
            flag.help
        ));
    }
    out.push_str(&format!(
        "  {:<30} {}\n",
        "-h, --help", "print this and exit"
    ));
    out
}

/// A command line that parsed. Every flag the operator wrote is here and nothing
/// else, so a getter's answer is the one the flags were checked on.
#[derive(Debug, Default)]
pub struct Options {
    values: Vec<(&'static str, Stored)>,
}

#[derive(Debug)]
enum Stored {
    Flag,
    Text(String),
    Number(u64),
    /// `None` is `any`: the gate is off, which is a decision, not an absence.
    Ports(Option<Vec<u16>>),
    Switch(bool),
    Net(Net),
    /// A named key file: the kid a ticket may name, and where the bytes are.
    KeyFile {
        kid: String,
        path: String,
    },
}

impl Options {
    pub fn present(&self, name: &str) -> bool {
        self.values.iter().any(|(seen, _)| *seen == name)
    }

    pub fn text(&self, name: &str) -> Option<&str> {
        self.values.iter().find_map(|(seen, value)| match value {
            Stored::Text(text) if *seen == name => Some(text.as_str()),
            _ => None,
        })
    }

    /// A number, already range-checked by [`parse`]; the getters below narrow it
    /// to the type the flag's kind declares.
    fn number(&self, name: &str) -> Option<u64> {
        self.values.iter().find_map(|(seen, value)| match value {
            Stored::Number(number) if *seen == name => Some(*number),
            _ => None,
        })
    }

    pub fn u16(&self, name: &str) -> Option<u16> {
        self.number(name).map(|number| number as u16)
    }

    pub fn u32(&self, name: &str) -> Option<u32> {
        self.number(name).map(|number| number as u32)
    }

    pub fn u64(&self, name: &str) -> Option<u64> {
        self.number(name)
    }

    pub fn usize(&self, name: &str) -> Option<usize> {
        self.number(name).map(|number| number as usize)
    }

    /// `Some(None)` is `any`; `None` is the flag being absent.
    pub fn ports(&self, name: &str) -> Option<Option<Vec<u16>>> {
        self.values.iter().find_map(|(seen, value)| match value {
            Stored::Ports(ports) if *seen == name => Some(ports.clone()),
            _ => None,
        })
    }

    /// Every entry of a repeatable net flag, in the order given.
    pub fn nets(&self, name: &str) -> Vec<Net> {
        self.values
            .iter()
            .filter_map(|(seen, value)| match value {
                Stored::Net(net) if *seen == name => Some(*net),
                _ => None,
            })
            .collect()
    }

    /// Every entry of a repeatable key flag, in the order given.
    pub fn key_files(&self, name: &str) -> Vec<(&str, &str)> {
        self.values
            .iter()
            .filter_map(|(seen, value)| match value {
                Stored::KeyFile { kid, path } if *seen == name => {
                    Some((kid.as_str(), path.as_str()))
                }
                _ => None,
            })
            .collect()
    }

    pub fn switch(&self, name: &str) -> Option<bool> {
        self.values.iter().find_map(|(seen, value)| match value {
            Stored::Switch(on) if *seen == name => Some(*on),
            _ => None,
        })
    }
}

/// Read a command line, or say exactly what is wrong with it.
pub fn parse<I: IntoIterator<Item = String>>(args: I) -> Result<Options, Failure> {
    let mut values: Vec<(&'static str, Stored)> = Vec::new();
    for arg in args {
        if arg == "--help" || arg == "-h" {
            return Err(Failure::Help);
        }
        let Some(body) = arg.strip_prefix("--") else {
            return Err(Failure::Positional(arg));
        };
        let (name, value) = match body.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (body, None),
        };
        let flag = FLAGS
            .iter()
            .find(|flag| flag.name == name)
            .ok_or_else(|| Failure::Unknown(name.to_string()))?;
        if !flag.kind.repeatable() && values.iter().any(|(seen, _)| *seen == flag.name) {
            return Err(Failure::Duplicate(flag.name));
        }
        let stored = match (flag.kind, value) {
            (Kind::Bool, None) => Stored::Flag,
            (Kind::Bool, Some(_)) => return Err(Failure::UnexpectedValue(flag.name)),
            (_, None) => return Err(Failure::MissingValue(flag.name)),
            (kind, Some(value)) => store(kind, flag.name, value)?,
        };
        values.push((flag.name, stored));
    }
    Ok(Options { values })
}

/// Check one value against its flag's kind. A refusal names the flag, because the
/// operator has to be able to find the typo.
fn store(kind: Kind, flag: &'static str, value: &str) -> Result<Stored, Failure> {
    let bad = || Failure::BadValue {
        flag,
        value: value.to_string(),
        expected: kind.expected(),
    };
    match kind {
        Kind::Bool => Err(bad()),
        Kind::Switch => match value {
            "on" => Ok(Stored::Switch(true)),
            "off" => Ok(Stored::Switch(false)),
            _ => Err(bad()),
        },
        Kind::List | Kind::File => {
            if value.is_empty() {
                Err(bad())
            } else {
                Ok(Stored::Text(value.to_string()))
            }
        }
        // Checked here and not only where it is parsed: a flag this binary reads is
        // refused by the command line, so the refusal names the flag and not
        // whichever line of `main` got to it first.
        Kind::Url => {
            let ok = (value.starts_with("https://") || value.starts_with("http://"))
                && value.len() > "https://".len()
                && !value.contains(char::is_whitespace);
            if ok {
                Ok(Stored::Text(value.to_string()))
            } else {
                Err(bad())
            }
        }
        Kind::AddrNet => Net::parse(value).map(Stored::Net).map_err(|_| bad()),
        // Split at the first colon, so a Windows path's own `C:` stays in the
        // path rather than being read as part of the kid.
        Kind::KeyFile => match value.split_once(':') {
            Some((kid, path)) if !kid.is_empty() && !path.is_empty() => Ok(Stored::KeyFile {
                kid: kid.to_string(),
                path: path.to_string(),
            }),
            _ => Err(bad()),
        },
        Kind::Addr => {
            if format!("{value}:0").parse::<SocketAddr>().is_ok() {
                Ok(Stored::Text(value.to_string()))
            } else {
                Err(bad())
            }
        }
        Kind::Ports => {
            if value.trim().eq_ignore_ascii_case("any") {
                return Ok(Stored::Ports(None));
            }
            let mut ports = Vec::new();
            for entry in value.split(',') {
                ports.push(entry.trim().parse::<u16>().map_err(|_| bad())?);
            }
            if ports.is_empty() {
                return Err(bad());
            }
            Ok(Stored::Ports(Some(ports)))
        }
        Kind::U16 | Kind::U32 | Kind::U64 | Kind::Usize => {
            let number = value.parse::<u64>().map_err(|_| bad())?;
            let fits = match kind {
                Kind::U16 => number <= u16::MAX as u64,
                Kind::U32 => number <= u32::MAX as u64,
                Kind::Usize => number <= usize::MAX as u64,
                _ => true,
            };
            if fits {
                Ok(Stored::Number(number))
            } else {
                Err(bad())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|arg| arg.to_string()).collect()
    }

    #[test]
    fn every_flag_accepts_a_plain_value() {
        for flag in FLAGS {
            let value = match flag.kind {
                Kind::Bool => continue,
                Kind::Switch => "on",
                Kind::Ports => "any",
                Kind::Addr => "127.0.0.1",
                Kind::AddrNet => "10.60.1.2",
                Kind::KeyFile => "k1:/etc/posthouse/ticket.key",
                Kind::List | Kind::File => "x",
                Kind::Url => "https://demo.example/api/usage",
                _ => "1",
            };
            let line = args(&[&format!("--{}={value}", flag.name)]);
            assert!(parse(line).is_ok(), "--{} refused {value}", flag.name);
        }
    }

    #[test]
    fn a_misspelled_host_flag_is_named_not_dropped() {
        let error = parse(args(&["--allow-host=a.example"])).unwrap_err();
        assert_eq!(error, Failure::Unknown("allow-host".to_string()));
        assert!(error.to_string().contains("--allow-host"));
    }

    #[test]
    fn a_trust_list_is_a_set_and_every_other_flag_is_not() {
        let line = args(&["--trusted-proxy=10.60.1.2", "--trusted-proxy=10.60.0.0/16"]);
        let opts = parse(line).expect("a repeated trust entry");
        assert_eq!(
            opts.nets("trusted-proxy")
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["10.60.1.2/32", "10.60.0.0/16"]
        );
        let error = parse(args(&["--port=1", "--port=2"])).unwrap_err();
        assert_eq!(
            error,
            Failure::Duplicate("port"),
            "a repeated flag stays a mistake"
        );
        let error = parse(args(&["--trusted-proxy=10.60.1.2/40"])).unwrap_err();
        assert!(
            error.to_string().contains("--trusted-proxy"),
            "a bad trust entry names its flag: {error}"
        );
    }

    #[test]
    fn a_usage_line_exists_for_every_flag() {
        let help = usage();
        for flag in FLAGS {
            assert!(help.contains(flag.name), "{} is undocumented", flag.name);
        }
        assert!(help.contains("--help"));
    }
}
