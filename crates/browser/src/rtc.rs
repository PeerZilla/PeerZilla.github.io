//! RTCPeerConnection helpers: non-trickle offer/answer (complete gathering),
//! one ordered reliable binary data channel, SCTP limits and route inspection.

use wasm_bindgen::{JsCast, JsValue};
use web_sys::{
    RtcConfiguration, RtcDataChannel, RtcDataChannelInit, RtcIceGatheringState, RtcPeerConnection,
    RtcSdpType, RtcSessionDescriptionInit,
};

pub const LABEL: &str = "peerzilla-v1";

/// New peer connection. An empty `ice_urls` means host candidates only (strict S0).
pub fn new_peer(ice_urls: &[&str]) -> Result<RtcPeerConnection, JsValue> {
    let cfg = RtcConfiguration::new();
    let servers = js_sys::Array::new();
    for url in ice_urls {
        let s = js_sys::Object::new();
        js_sys::Reflect::set(&s, &"urls".into(), &JsValue::from_str(url))?;
        servers.push(&s);
    }
    js_sys::Reflect::set(&cfg, &"iceServers".into(), &servers)?;
    RtcPeerConnection::new_with_configuration(&cfg)
}

pub fn create_channel(pc: &RtcPeerConnection) -> RtcDataChannel {
    let init = RtcDataChannelInit::new();
    let _ = js_sys::Reflect::set(&init, &"ordered".into(), &JsValue::TRUE);
    let ch = pc.create_data_channel_with_data_channel_dict(LABEL, &init);
    ch.set_binary_type(web_sys::RtcDataChannelType::Arraybuffer);
    ch
}

/// Upper bound on non-trickle gathering.
const GATHER_TIMEOUT_MS: i32 = 8000;
/// Once every candidate type the configuration can produce is present, gathering
/// ends after this long without a new candidate. Browsers often never report
/// `complete` promptly (an interface that cannot gather keeps it pending), and
/// waiting out the full timeout on both sides only delays pairing.
const GATHER_SETTLE_MS: i32 = 600;

/// Which server-derived candidate types the configuration asks for.
fn wanted_types(pc: &RtcPeerConnection) -> (bool, bool) {
    let (mut stun, mut turn) = (false, false);
    let cfg = crate::call(pc, "getConfiguration", &[]).unwrap_or(JsValue::UNDEFINED);
    let servers = crate::get(&cfg, "iceServers");
    if js_sys::Array::is_array(&servers) {
        for s in js_sys::Array::from(&servers).iter() {
            let urls = crate::get(&s, "urls");
            let list: Vec<String> = if js_sys::Array::is_array(&urls) {
                js_sys::Array::from(&urls)
                    .iter()
                    .filter_map(|u| u.as_string())
                    .collect()
            } else {
                urls.as_string().into_iter().collect()
            };
            for u in list {
                let u = u.to_ascii_lowercase();
                stun |= u.starts_with("stun:") || u.starts_with("stuns:");
                turn |= u.starts_with("turn:") || u.starts_with("turns:");
            }
        }
    }
    (stun, turn)
}

/// Candidate lines of an SDP.
fn candidates(sdp: &str) -> impl Iterator<Item = &str> {
    sdp.lines()
        .map(str::trim)
        .filter(|l| l.starts_with("a=candidate:"))
}

async fn wait_gathering(pc: &RtcPeerConnection) {
    let (want_srflx, want_relay) = wanted_types(pc);
    let (mut waited, mut quiet, mut seen) = (0, 0, 0usize);
    while pc.ice_gathering_state() != RtcIceGatheringState::Complete && waited < GATHER_TIMEOUT_MS {
        let sdp = pc.local_description().map(|d| d.sdp()).unwrap_or_default();
        let (mut n, mut srflx, mut relay) = (0usize, false, false);
        for c in candidates(&sdp) {
            n += 1;
            srflx |= c.contains(" typ srflx");
            relay |= c.contains(" typ relay");
        }
        if n != seen {
            seen = n;
            quiet = 0;
        }
        // With STUN configured, a server-reflexive candidate is what lets peers on
        // different networks connect (a relay candidate also shows the servers
        // answered). If none arrives, the full timeout applies.
        let enough = n > 0 && (!want_relay || relay) && (!want_srflx || srflx || relay);
        if enough && quiet >= GATHER_SETTLE_MS {
            break;
        }
        crate::timer::sleep(50).await;
        waited += 50;
        quiet += 50;
    }
}

/// The gathered local description. Without a single candidate the other side
/// has nothing to connect to, so that is an error rather than a useless offer.
fn local_sdp(pc: &RtcPeerConnection) -> Result<String, JsValue> {
    let sdp = pc
        .local_description()
        .map(|d| d.sdp())
        .ok_or_else(|| JsValue::from_str("no local description"))?;
    if candidates(&sdp).next().is_none() {
        return Err(JsValue::from_str("no ICE candidates"));
    }
    Ok(sdp)
}

/// True once ICE or the overall connection has definitively failed.
pub fn failed(pc: &RtcPeerConnection) -> bool {
    pc.ice_connection_state() == web_sys::RtcIceConnectionState::Failed
        || pc.connection_state() == web_sys::RtcPeerConnectionState::Failed
}

fn desc(kind: RtcSdpType, sdp: &str) -> RtcSessionDescriptionInit {
    let d = RtcSessionDescriptionInit::new(kind);
    let _ = js_sys::Reflect::set(&d, &"sdp".into(), &JsValue::from_str(sdp));
    d
}

/// Creates an offer and waits for complete candidate gathering (bounded).
pub async fn offer(pc: &RtcPeerConnection) -> Result<String, JsValue> {
    let o = wasm_bindgen_futures::JsFuture::from(pc.create_offer()).await?;
    let sdp = crate::get(&o, "sdp").as_string().unwrap_or_default();
    wasm_bindgen_futures::JsFuture::from(pc.set_local_description(&desc(RtcSdpType::Offer, &sdp)))
        .await?;
    wait_gathering(pc).await;
    local_sdp(pc)
}

/// Applies the exact authenticated offer, answers, and waits for gathering.
pub async fn answer(pc: &RtcPeerConnection, offer_sdp: &str) -> Result<String, JsValue> {
    wasm_bindgen_futures::JsFuture::from(
        pc.set_remote_description(&desc(RtcSdpType::Offer, offer_sdp)),
    )
    .await?;
    let a = wasm_bindgen_futures::JsFuture::from(pc.create_answer()).await?;
    let sdp = crate::get(&a, "sdp").as_string().unwrap_or_default();
    wasm_bindgen_futures::JsFuture::from(pc.set_local_description(&desc(RtcSdpType::Answer, &sdp)))
        .await?;
    wait_gathering(pc).await;
    local_sdp(pc)
}

pub async fn apply_answer(pc: &RtcPeerConnection, answer_sdp: &str) -> Result<(), JsValue> {
    wasm_bindgen_futures::JsFuture::from(
        pc.set_remote_description(&desc(RtcSdpType::Answer, answer_sdp)),
    )
    .await?;
    Ok(())
}

/// Negotiated SCTP max message size, if the browser reports one.
pub fn max_message_size(pc: &RtcPeerConnection) -> Option<f64> {
    let sctp = crate::get(pc, "sctp");
    if sctp.is_null() || sctp.is_undefined() {
        return None;
    }
    crate::get(&sctp, "maxMessageSize").as_f64()
}

/// True if the selected candidate pair uses a TURN relay; `None` when unknown.
pub async fn uses_relay(pc: &RtcPeerConnection) -> Option<bool> {
    let stats = wasm_bindgen_futures::JsFuture::from(pc.get_stats())
        .await
        .ok()?;
    let values = crate::call(&stats, "values", &[]).ok()?;
    let arr = js_sys::Array::from(&values);
    let mut local_id = None;
    for v in arr.iter() {
        let ty = crate::get(&v, "type").as_string();
        let state = crate::get(&v, "state").as_string();
        let nominated = crate::get(&v, "nominated").as_bool().unwrap_or(false);
        if ty.as_deref() == Some("candidate-pair")
            && state.as_deref() == Some("succeeded")
            && nominated
        {
            local_id = crate::get(&v, "localCandidateId").as_string();
        }
    }
    let local_id = local_id?;
    for v in arr.iter() {
        if crate::get(&v, "id").as_string().as_deref() == Some(local_id.as_str()) {
            return Some(crate::get(&v, "candidateType").as_string().as_deref() == Some("relay"));
        }
    }
    None
}

pub fn send_bytes(ch: &RtcDataChannel, bytes: &[u8]) -> Result<(), JsValue> {
    ch.send_with_u8_array(bytes)
}

pub fn message_bytes(ev: &web_sys::MessageEvent) -> Option<Vec<u8>> {
    let data = ev.data();
    let buf: js_sys::ArrayBuffer = data.dyn_into().ok()?;
    Some(js_sys::Uint8Array::new(&buf).to_vec())
}
