//! §1 of the accounts design (`specs/accounts-and-quotas.md` in the Hollis
//! drive): the signed account ticket a front mints and this relay verifies
//! without asking anyone.
//!
//! ```text
//! v1.<kid>.<account_id>.<quota_class>.<exp_unix>.<base64url(hmac_sha256(key, the-fields-before-this-one))>
//! ```
//!
//! It travels in the `HELLO` `token` field, a wire slot draft 01 §4.1 already
//! has — this module adds no frame and no field, so a peer that sends nothing
//! behaves exactly as a relay without a key. Verification is stateless:
//! signature, expiry, known `kid`, known class. Every refusal is `None`, which
//! the carrier turns into the same fresh, unauthenticated session a bad session
//! token gets (§8.4): a refusal that said *why* would be an oracle for forging
//! tickets against.
//!
//! The class is a name, never a number. The numbers live in
//! [`crate::config::QUOTA_CLASSES`], which this binary owns: a client that
//! edited a number inside its own ticket would otherwise choose its own quota,
//! and the signature only protects what was signed.

use std::fmt;

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// The only ticket version this build verifies. A second version is a second
/// format, and it gets its own prefix rather than a flag.
pub const VERSION: &str = "v1";

/// The longest ticket this build will read from a `HELLO`. It is below `wtp`'s
/// own 256-byte bound on the field, so a ticket that would not fit there is
/// refused here rather than truncated somewhere else.
pub const MAX_LEN: usize = 256;

/// The shortest key material this relay accepts. HMAC's security is the key's,
/// and a four-character key written into a file by mistake is the failure this
/// bound exists to catch.
pub const MIN_KEY_LEN: usize = 32;

/// One `--ticket-key <kid>:<path>`: a name the ticket can name, and the bytes
/// the front signs with. The secret is never published, logged or formatted.
pub struct Key {
    kid: String,
    secret: Vec<u8>,
}

impl Key {
    /// Reads one key file. The file is the front's secret verbatim, with
    /// trailing line endings removed (a `openssl rand -base64 32 > key` file
    /// ends in a newline, and so does one written by an editor), because a key
    /// that differs by one byte between the two halves is a key that verifies
    /// nothing and says so one refusal at a time.
    ///
    /// On unix the file must not be readable or writable by anyone but its
    /// owner: this is the one file in the deployment whose loss is every
    /// account's loss.
    pub fn read(kid: &str, path: &str) -> Result<Self, String> {
        let named = format!("--ticket-key={kid}:{path}");
        if !kid_ok(kid) {
            return Err(format!(
                "{named}: a kid is 1 to 32 characters of A-Z, a-z, 0-9, '-' or '_'"
            ));
        }
        let meta = std::fs::metadata(path).map_err(|err| format!("{named}: {err}"))?;
        if !meta.is_file() {
            return Err(format!("{named}: not a file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mode = meta.mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(format!(
                    "{named}: mode is {mode:o}, which lets another account read this \
                     deployment's tickets; chmod 600 it"
                ));
            }
        }
        let text = std::fs::read_to_string(path).map_err(|err| format!("{named}: {err}"))?;
        let secret = text.trim_end_matches(['\r', '\n']).as_bytes().to_vec();
        if secret.len() < MIN_KEY_LEN {
            return Err(format!(
                "{named}: a ticket key is at least {MIN_KEY_LEN} bytes, this one is {}",
                secret.len()
            ));
        }
        Ok(Self {
            kid: kid.to_string(),
            secret,
        })
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The key material, for the one other thing that signs with this deployment's
    /// ticket key: the usage rollup (`crate::usage`). Not `pub` on the struct
    /// field, so the redacted `Debug` above is the only accidental way out.
    pub fn secret(&self) -> &[u8] {
        &self.secret
    }
}

/// Deliberately opaque: a `Debug` that printed the key would put the
/// deployment's minting secret in every log line that formatted the config.
impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Key {{ kid: {:?}, secret: [redacted] }}", self.kid)
    }
}

/// The keys this relay accepts, in the order they were configured. Two at once
/// is the point: a rotation is a deploy of the front, then a deploy of the
/// relay once no ticket names the old kid, rather than a flag day.
#[derive(Debug, Default)]
pub struct Tickets {
    keys: Vec<Key>,
}

impl Clone for Tickets {
    /// Cloning copies the key material with the rest of the config. It is a
    /// `Config`, which is already shared as an `Arc` everywhere it matters, and
    /// a secret that cannot be cloned would mean a second config type.
    fn clone(&self) -> Self {
        Self {
            keys: self
                .keys
                .iter()
                .map(|key| Key {
                    kid: key.kid.clone(),
                    secret: key.secret.clone(),
                })
                .collect(),
        }
    }
}

/// A verified ticket: who it is, and the class whose numbers this relay owns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub id: String,
    pub class: &'static crate::config::QuotaClass,
}

impl Tickets {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, key: Key) {
        self.keys.push(key);
    }

    /// Whether this relay verifies tickets at all. Without a key the `HELLO`
    /// token field is not read, which is today's relay and keeps an existing
    /// client working.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// The kids this relay accepts, for the policy card.
    pub fn kids(&self) -> Vec<&str> {
        self.keys.iter().map(|key| key.kid()).collect()
    }

    /// The key a rollup is signed with: the first configured, so a rotation keeps
    /// one signer rather than two and the front verifies against the kid it holds.
    pub fn first(&self) -> Option<&Key> {
        self.keys.first()
    }

    /// The account a `HELLO` token names, or `None` for anything this relay
    /// cannot stand behind: a missing ticket, a bad signature, an expired one,
    /// an unknown kid, an unknown class, or a shape that is not a ticket.
    pub fn verify(&self, token: &[u8], now_unix: u64) -> Option<Account> {
        if self.keys.is_empty() || token.is_empty() || token.len() > MAX_LEN {
            return None;
        }
        let text = std::str::from_utf8(token).ok()?;
        // Split off the signature first, so the fields that are signed and the
        // fields that are checked are the same fields and no delimiter inside
        // the signature can move a boundary.
        let (signed, signature) = text.rsplit_once('.')?;
        let mut fields = signed.split('.');
        if fields.next()? != VERSION {
            return None;
        }
        let kid = fields.next()?;
        let account = fields.next()?;
        let class = fields.next()?;
        let expires = fields.next()?;
        if fields.next().is_some() {
            return None;
        }
        if !kid_ok(kid) || !name_ok(account) || !name_ok(class) || account.len() > 64 {
            return None;
        }
        let expires: u64 = if expires.bytes().all(|b| b.is_ascii_digit()) {
            expires.parse().ok()?
        } else {
            return None;
        };
        // Expiry is checked before the signature only because it costs less; it
        // refuses identically, so the order is not an oracle.
        if expires <= now_unix {
            return None;
        }
        let expected = b64url_decode(signature)?;
        let key = self.keys.iter().find(|key| key.kid == kid)?;
        let mac = hmac_sha256(&key.secret, signed.as_bytes());
        if !constant_time_eq(&mac, &expected) {
            return None;
        }
        Some(Account {
            id: account.to_string(),
            class: crate::config::quota_class(class)?,
        })
    }
}

/// The clock every expiry is judged against.
pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// The tag a ticket and a usage rollup are both signed with. `pub` because the
/// rollup is signed with the same key and the same primitive, and a second HMAC
/// written somewhere else is a second thing to get wrong.
pub fn hmac_sha256(secret: &[u8], message: &[u8]) -> [u8; 32] {
    // `new_from_slice` on HMAC takes any key length; it is the key the operator
    // wrote, and a longer key is hashed to 32 bytes rather than refused.
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC takes a key of any length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

/// A comparison that takes the same time whichever byte differs: a signature
/// check that returned early would leak the length of the matching prefix to
/// anyone who could time it.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

fn kid_ok(kid: &str) -> bool {
    !kid.is_empty()
        && kid.len() <= 32
        && kid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Account ids and class names: the characters a URL path and a JSON string
/// both carry unescaped, and never the `.` that separates ticket fields. `pub`
/// in the crate because the deny list (`crate::deny`) validates its lines with
/// the same predicate a ticket's account field is held to: a list that accepted
/// an id this relay could never see in a ticket would deny nobody.
pub(crate) fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// base64url without padding — what this module decodes and what the usage
/// rollup's signature is written in. The encoder lives beside the decoder so the
/// two alphabets cannot be one character apart.
pub fn b64url_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 4 / 3 + 4);
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for &byte in bytes {
        accumulator = (accumulator << 8) | byte as u32;
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            out.push(B64URL[((accumulator >> bits) & 0x3f) as usize] as char);
            accumulator &= (1 << bits) - 1;
        }
    }
    if bits > 0 {
        out.push(B64URL[((accumulator << (6 - bits)) & 0x3f) as usize] as char);
    }
    out
}

/// base64url without padding, the encoding a ticket's signature travels in. No
/// dependency: this is the only decoding this binary does, and a decoder that
/// accepts padding or a stray character is a decoder that accepts a shape the
/// front never wrote.
fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for &byte in bytes {
        let value = B64URL.iter().position(|&c| c == byte)? as u32;
        accumulator = (accumulator << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((accumulator >> bits) as u8);
            accumulator &= (1 << bits) - 1;
        }
    }
    // The leftover bits are padding and must be zero, or two different strings
    // would decode to the same signature.
    if accumulator != 0 {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tickets() -> Tickets {
        let mut tickets = Tickets::new();
        tickets.push(Key {
            kid: "k1".to_string(),
            secret: b"a test key that is long enough to be a key".to_vec(),
        });
        tickets
    }

    /// The front's half, written here the way the front writes it, so this
    /// module is checked against the format and not against itself.
    fn mint(kid: &str, secret: &[u8], account: &str, class: &str, expires: u64) -> String {
        let signed = format!("v1.{kid}.{account}.{class}.{expires}");
        let mac = hmac_sha256(secret, signed.as_bytes());
        let mut signature = String::new();
        let mut accumulator = 0u32;
        let mut bits = 0u32;
        for byte in mac {
            accumulator = (accumulator << 8) | byte as u32;
            bits += 8;
            while bits >= 6 {
                bits -= 6;
                signature.push(B64URL[((accumulator >> bits) & 0x3f) as usize] as char);
                accumulator &= (1 << bits) - 1;
            }
        }
        if bits > 0 {
            signature.push(B64URL[((accumulator << (6 - bits)) & 0x3f) as usize] as char);
        }
        format!("{signed}.{signature}")
    }

    const KEY: &[u8] = b"a test key that is long enough to be a key";

    #[test]
    fn a_ticket_the_front_minted_names_its_account_and_class() {
        let ticket = mint("k1", KEY, "acct-1", "free", 1_700_000_600);
        let account = tickets()
            .verify(ticket.as_bytes(), 1_700_000_000)
            .expect("a valid ticket verifies");
        assert_eq!(account.id, "acct-1");
        assert_eq!(account.class.name, "free");
    }

    #[test]
    fn the_signature_is_over_every_field_before_it() {
        // One field edited in a ticket signed for another keeps a valid shape
        // and a valid base64 signature, and is refused: the signature is what
        // decides, not the shape.
        let ticket = mint("k1", KEY, "acct-1", "free", 1_700_000_600);
        let (signed, signature) = ticket.rsplit_once('.').expect("a signature");
        let edited = signed.replace("acct-1", "acct-2");
        assert!(
            tickets()
                .verify(format!("{edited}.{signature}").as_bytes(), 1_700_000_000)
                .is_none(),
            "an edited account id kept its signature"
        );
        let upgraded = signed.replace(".free.", ".paid.");
        assert!(
            tickets()
                .verify(format!("{upgraded}.{signature}").as_bytes(), 1_700_000_000)
                .is_none(),
            "an edited class kept its signature"
        );
        let later = signed.replace("1700000600", "1700000900");
        assert!(
            tickets()
                .verify(format!("{later}.{signature}").as_bytes(), 1_700_000_000)
                .is_none(),
            "an edited expiry kept its signature"
        );
    }

    #[test]
    fn expiry_is_a_unix_second_and_the_boundary_itself_is_expired() {
        let ticket = mint("k1", KEY, "acct-1", "free", 1_700_000_600);
        assert!(tickets().verify(ticket.as_bytes(), 1_700_000_599).is_some());
        assert!(tickets().verify(ticket.as_bytes(), 1_700_000_600).is_none());
    }

    #[test]
    fn a_kid_this_relay_does_not_know_or_a_key_it_does_not_hold_is_refused() {
        let unknown = mint("k9", KEY, "acct-1", "free", 1_700_000_600);
        assert!(
            tickets()
                .verify(unknown.as_bytes(), 1_700_000_000)
                .is_none(),
            "an unknown kid verified"
        );
        let other = mint(
            "k1",
            b"some other key that is also long enough",
            "acct-1",
            "free",
            1_700_000_600,
        );
        assert!(
            tickets().verify(other.as_bytes(), 1_700_000_000).is_none(),
            "a ticket signed with another key verified"
        );
    }

    #[test]
    fn an_unknown_class_is_refused_rather_than_defaulted() {
        let ticket = mint("k1", KEY, "acct-1", "enterprise", 1_700_000_600);
        assert!(tickets().verify(ticket.as_bytes(), 1_700_000_000).is_none());
    }

    #[test]
    fn no_key_means_no_verification_and_a_bad_ticket_is_indistinguishable() {
        assert!(Tickets::new()
            .verify(b"v1.k1.acct-1.free.1700000600.AAAA", 1_700_000_000)
            .is_none());
        let ticket = mint("k1", KEY, "acct-1", "free", 1_700_000_600);
        for refusal in [
            String::new(),
            "garbage".to_string(),
            ticket.replace(".free.", ".paid."),
            format!("{ticket}."),
        ] {
            assert!(
                tickets()
                    .verify(refusal.as_bytes(), 1_700_000_000)
                    .is_none(),
                "{refusal:?} verified"
            );
        }
    }

    #[test]
    fn the_base64url_encoding_is_the_unpadded_one_and_nothing_else() {
        assert_eq!(b64url_decode("").as_deref(), Some(&[][..]));
        assert_eq!(b64url_decode("AA").as_deref(), Some(&[0u8][..]));
        // Standard base64's `+` and `/` are not this alphabet.
        assert!(b64url_decode("+/+/").is_none());
        // Padding is not written by the front, so accepting it would accept a
        // shape no mint produces.
        assert!(b64url_decode("AA==").is_none());
        assert!(b64url_decode("a").is_none());
    }
}
