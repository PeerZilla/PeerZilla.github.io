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

async fn wait_gathering(pc: &RtcPeerConnection, timeout_ms: i32) {
    let mut waited = 0;
    while pc.ice_gathering_state() != RtcIceGatheringState::Complete && waited < timeout_ms {
        crate::timer::sleep(50).await;
        waited += 50;
    }
}

fn local_sdp(pc: &RtcPeerConnection) -> Result<String, JsValue> {
    pc.local_description()
        .map(|d| d.sdp())
        .ok_or_else(|| JsValue::from_str("no local description"))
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
    wait_gathering(pc, 8000).await;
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
    wait_gathering(pc, 8000).await;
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
