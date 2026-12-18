use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE};

use super::*;

pub(super) fn parse(f: &mut Fields<'_>, caps: &Capabilities) -> R<JuicityOpts> {
    let (server, port) = server_port(f)?;
    let uuid = f.req_string("uuid")?;
    let password = f.req_string("password")?;
    if server.is_empty() || port == 0 || password.is_empty() || uuid.is_empty() {
        return Err(ConfigError::new("juicity requires a server, port, uuid and password").into());
    }
    let mut tls = tls_without_reality(f, "sni", caps)?;
    tls.enabled = true;
    let allow_insecure = f.boolean("allow-insecure")?;
    tls.skip_cert_verify |= allow_insecure;
    let pin = f.string("pinned-certchain-sha256")?;
    let pinned_chain = if pin.is_empty() {
        None
    } else {
        Some(chain_pin(&pin).ok_or_else(|| {
            ConfigError::new("juicity: pinned-certchain-sha256 must encode 32 bytes")
        })?)
    };
    let mut congestion_controller = f.string("congestion-controller")?;
    let alias = f.string("congestion-control")?;
    if congestion_controller.is_empty() {
        congestion_controller = alias;
    }
    Ok(JuicityOpts {
        server,
        port,
        ip: f.string("ip")?,
        uuid,
        password,
        tls,
        pinned_chain,
        congestion_controller,
        cwnd: f.u32("cwnd")?,
        bbr_profile: f.string("bbr-profile")?,
        receive_stream_window: f.u64("recv-window-conn")?,
        receive_conn_window: f.u64("recv-window")?,
        disable_mtu_discovery: f.boolean("disable-mtu-discovery")?,
        heartbeat_interval: f.u32("heartbeat-interval")?,
    })
}

fn chain_pin(value: &str) -> Option<[u8; 32]> {
    hex::decode(value)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .or_else(|| {
            [URL_SAFE, URL_SAFE_NO_PAD, STANDARD, STANDARD_NO_PAD]
                .into_iter()
                .find_map(|codec| codec.decode(value).ok()?.try_into().ok())
        })
}
