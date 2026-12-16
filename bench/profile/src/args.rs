//! `--name=value` and `--flag` from the command line, nothing else.

pub struct Args {
    argv: Vec<String>,
}

impl Args {
    pub fn new() -> Self {
        Self {
            argv: std::env::args().skip(1).collect(),
        }
    }

    pub fn get(&self, name: &str) -> Option<String> {
        self.argv
            .iter()
            .find_map(|a| a.strip_prefix(&format!("--{name}=")).map(str::to_string))
    }

    pub fn has(&self, name: &str) -> bool {
        self.argv.iter().any(|a| a == &format!("--{name}"))
    }

    pub fn num<T: std::str::FromStr>(&self, name: &str, default: T) -> T {
        self.get(name)
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    }

    pub fn or(&self, name: &str, default: &str) -> String {
        self.get(name).unwrap_or_else(|| default.to_string())
    }
}
