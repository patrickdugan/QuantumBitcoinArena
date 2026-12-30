//! Minimal Bitcoin Core JSON-RPC client (HTTP basic auth, no TLS) for regtest.

use std::time::Duration;

use serde_json::{json, Value};

/// Connection to a local `bitcoind`.
pub struct Rpc {
    url: String,
    auth: String,
    agent: ureq::Agent,
    config_err: Option<String>,
}

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for ch in data.chunks(3) {
        let n = (u32::from(ch[0]) << 16) | (u32::from(*ch.get(1).unwrap_or(&0)) << 8) | u32::from(*ch.get(2).unwrap_or(&0));
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if ch.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if ch.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

fn valid_wallet_name(w: &str) -> bool {
    !w.is_empty()
        && w.len() <= 64
        && w != "."
        && w != ".."
        && w.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn valid_method_name(m: &str) -> bool {
    !m.is_empty() && m.len() <= 64 && m.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

impl Rpc {
    /// Connect to `127.0.0.1:port` with credentials.
    pub fn new(port: u16, user: &str, pass: &str) -> Self {
        let config_err = if port == 0 {
            Some("RPC port must be nonzero".into())
        } else if user.is_empty() || pass.is_empty() {
            Some("RPC username and password must be non-empty".into())
        } else if user.contains(':') || user.contains(['\r', '\n']) || pass.contains(['\r', '\n']) {
            Some("RPC credentials contain disallowed characters".into())
        } else {
            None
        };
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout(Duration::from_secs(30))
            .build();
        Self {
            url: format!("http://127.0.0.1:{port}"),
            auth: format!("Basic {}", b64(format!("{user}:{pass}").as_bytes())),
            agent,
            config_err,
        }
    }

    /// Fail-closed preflight ensuring the target node is running Bitcoin regtest.
    pub fn assert_regtest(&self) -> Result<(), String> {
        let info = self.call(None, "getblockchaininfo", json!([]))?;
        if info["chain"].as_str() != Some("regtest") {
            return Err("refusing RPC operation: Bitcoin Core chain is not regtest".into());
        }
        Ok(())
    }

    /// Call a method on the node (or on `wallet` if given).
    pub fn call(&self, wallet: Option<&str>, method: &str, params: Value) -> Result<Value, String> {
        if let Some(err) = &self.config_err {
            return Err(err.clone());
        }
        if !valid_method_name(method) {
            return Err("invalid RPC method name".into());
        }
        let url = match wallet {
            Some(w) => {
                if !valid_wallet_name(w) {
                    return Err("invalid wallet name".into());
                }
                format!("{}/wallet/{w}", self.url)
            }
            None => self.url.clone(),
        };
        let body = json!({"jsonrpc": "1.0", "id": "pqcd", "method": method, "params": params});
        let resp = self.agent.post(&url).set("Authorization", &self.auth).send_json(body);
        let v: Value = match resp {
            Ok(r) => {
                if (300..400).contains(&r.status()) {
                    return Err(format!("refused HTTP {} redirect from RPC endpoint", r.status()));
                }
                r.into_json().map_err(|e| e.to_string())?
            }
            Err(ureq::Error::Status(code, r)) => {
                if (300..400).contains(&code) {
                    return Err(format!("refused HTTP {code} redirect from RPC endpoint"));
                }
                r.into_json().map_err(|e| e.to_string())?
            }
            Err(e) => return Err(e.to_string()),
        };
        if v.get("id").and_then(Value::as_str) != Some("pqcd") {
            return Err("RPC response ID mismatch".into());
        }
        if !v["error"].is_null() {
            return Err(v["error"].to_string());
        }
        Ok(v["result"].clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn rejects_wallet_path_traversal_and_bad_config() {
        let rpc = Rpc::new(18643, "pqcd", "pw");
        for bad_wallet in ["../other", "a/b", "w?x=1", "w#frag", "..", "", "a b"] {
            assert!(rpc.call(Some(bad_wallet), "getbalance", json!([])).is_err(), "{bad_wallet}");
        }
        assert!(rpc.call(None, "bad method", json!([])).is_err());
        assert!(Rpc::new(0, "pqcd", "pw").call(None, "getblockchaininfo", json!([])).is_err());
        assert!(Rpc::new(18643, "bad:user", "pw").call(None, "getblockchaininfo", json!([])).is_err());
        assert!(Rpc::new(18643, "pqcd\r\n", "pw").call(None, "getblockchaininfo", json!([])).is_err());
    }

    #[test]
    fn refuses_http_redirects_without_following() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let resp = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes());
        });
        let rpc = Rpc::new(port, "pqcd", "pw");
        let err = rpc.call(None, "getblockchaininfo", json!([])).unwrap_err();
        assert!(err.contains("redirect") || err.contains("302"), "got: {err}");
        handle.join().unwrap();
    }
}
