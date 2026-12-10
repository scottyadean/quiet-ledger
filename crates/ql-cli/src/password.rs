//! Read passwords and other secrets from an environment variable (for
//! scripts) or a hidden prompt.

use zeroize::Zeroizing;

use crate::BoxResult;
use crate::keystore::validate_password;

pub const WALLET_ENV: &str = "QL_PASSWORD";
/// Optional BIP-39 passphrase for `ql wallet new/restore --passphrase`.
pub const PASSPHRASE_ENV: &str = "QL_PASSPHRASE";

/// Read a secret from `env`, or prompt without echo. `confirm` asks twice
/// when prompting, for secrets that would be costly to mistype.
pub fn read_secret(env: &str, prompt: &str, confirm: bool) -> BoxResult<Zeroizing<String>> {
    if let Ok(v) = std::env::var(env) {
        return Ok(Zeroizing::new(v));
    }
    let first = Zeroizing::new(rpassword::prompt_password(format!("{prompt}: "))?);
    if confirm {
        let again = Zeroizing::new(rpassword::prompt_password(format!("{prompt} (again): "))?);
        if *first != *again {
            return Err("entries do not match".into());
        }
    }
    Ok(first)
}

/// Read a password. `new` asks twice and enforces the minimum length.
pub fn read_password(env: &str, prompt: &str, new: bool) -> BoxResult<Zeroizing<String>> {
    let pw = read_secret(env, prompt, new)?;
    if new {
        validate_password(&pw)?;
    }
    Ok(pw)
}
