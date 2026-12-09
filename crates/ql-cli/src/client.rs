//! Wallet-side client for a running node: read state, sign locally, submit.
//! The wallet password and key never leave this process.

use serde::Deserialize;
use serde::de::DeserializeOwned;
use ureq::Agent;

use crate::BoxResult;
use crate::node::Node;
use crate::service::{FeeQuote, SubmitReceipt};

#[derive(Deserialize)]
struct NodeAccount {
    address: String,
    pending_nonce: u64,
}

#[derive(Deserialize)]
struct NodeState {
    initialized: bool,
    chain_id: String,
    accounts: Vec<NodeAccount>,
}

#[derive(Deserialize)]
struct ErrorBody {
    error: String,
}

fn agent() -> Agent {
    Agent::config_builder().http_status_as_error(false).build().new_agent()
}

fn read<T: DeserializeOwned>(mut resp: ureq::http::Response<ureq::Body>) -> BoxResult<T> {
    if resp.status().is_success() {
        return Ok(resp.body_mut().read_json::<T>()?);
    }
    let status = resp.status();
    let msg = resp.body_mut().read_json::<ErrorBody>().map(|e| e.error).unwrap_or_else(|_| status.to_string());
    Err(format!("node rejected request: {msg}").into())
}

/// Sign a transfer with a local wallet and submit it to the node at `url`.
/// Without `fee`, pays the node's currently suggested fee.
pub fn submit_transfer(
    node: &Node,
    url: &str,
    from: &str,
    password: &str,
    to: &str,
    amount: u64,
    fee: Option<u64>,
) -> BoxResult<SubmitReceipt> {
    let url = url.trim_end_matches('/');
    let agent = agent();
    let state: NodeState = read(agent.get(format!("{url}/api/state")).call()?)?;
    if !state.initialized {
        return Err("node has no ledger yet".into());
    }
    let sender = node.wallet(from)?.address.to_hex();
    let nonce = state.accounts.iter().find(|a| a.address == sender).map_or(0, |a| a.pending_nonce);
    let recipient = node.resolve(to)?;
    let fee = match fee {
        Some(f) => f,
        None => {
            let quote: FeeQuote = read(agent.get(format!("{url}/api/fee")).call()?)?;
            node.fee_or_default(from, &state.chain_id, None, quote.suggested_fee_per_byte)?
        }
    };
    let (st, _) = node.sign_transfer(from, password, recipient, amount, fee, &state.chain_id, nonce)?;
    read(agent.post(format!("{url}/api/submit")).send_json(&st)?)
}
