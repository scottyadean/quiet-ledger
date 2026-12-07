//! Read passwords from an environment variable (for scripts) or a hidden prompt.

use zeroize::Zeroizing;

use crate::BoxResult;
use crate::keystore::validate_password;

pub const WALLET_ENV: &str = "QL_PASSWORD";
pub const VALIDATOR_ENV: &str = "QL_VALIDATOR_PASSWORD";

/// Read a password. `new` asks twice and enforces the minimum length.
pub fn read_password(env: &str, prompt: &str, new: bool) -> BoxResult<Zeroizing<String>> {
    let pw = match std::env::var(env) {
        Ok(v) => Zeroizing::new(v),
        Err(_) => {
            let pw = Zeroizing::new(rpassword::prompt_password(format!("{prompt}: "))?);
            if new {
                let again = Zeroizing::new(rpassword::prompt_password(format!("{prompt} (again): "))?);
                if *pw != *again {
                    return Err("passwords do not match".into());
                }
            }
            pw
        }
    };
    if new {
        validate_password(&pw)?;
    }
    Ok(pw)
}
