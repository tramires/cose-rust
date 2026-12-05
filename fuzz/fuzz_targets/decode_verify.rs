#![no_main]
use cose::keys::{CoseKey, CoseKeySet};
use cose::message::CoseMessage;
use libfuzzer_sys::fuzz_target;

const PAYLOAD: &[u8] = b"This is the content.";

fn key_for<'a>(keys: &'a CoseKeySet, kid: Option<&[u8]>) -> Option<&'a CoseKey> {
    kid.and_then(|kid| keys.get_key(kid)).or(keys.keys.first())
}

fuzz_target!(|data: &[u8]| {
    let Some((len, rest)) = data.split_first_chunk::<2>() else {
        return;
    };

    let Some((keys_bytes, bytes)) = rest.split_at_checked(u16::from_be_bytes(*len).into()) else {
        return;
    };

    let mut keys = CoseKeySet::new();
    keys.bytes = keys_bytes.to_vec();
    if keys.decode().is_err() {
        return;
    }

    let mut msg = match CoseMessage::new_from_bytes(bytes.to_vec()) {
        Ok(msg) => msg,
        Err(_) => return,
    };

    if msg.init_decoder(None).is_err() {
        return;
    }

    if msg.agents().is_empty()
        && key_for(&keys, msg.header.kid()).is_some_and(|key| msg.key(key).is_ok())
    {
        if let Ok(payload) = msg.decode(None, None) {
            assert_eq!(payload, PAYLOAD, "decoded a modified payload");
        }
    }

    for i in 0..msg.agents().len() {
        let header = &msg.agents()[i].header;
        let key = key_for(&keys, header.kid());
        let sender = header.static_kid().and_then(|kid| keys.get_key(kid));
        let Some(agent) = msg.agent_mut(i) else {
            break;
        };
        if let Some(sender) = sender {
            agent.header.set_ecdh_key(sender.clone());
        }
        for c in 0..agent.header.counters().len() {
            if let Some(key) = key_for(&keys, agent.header.counters()[c].header.kid()) {
                let _ = agent.verify_counter(c, key, None);
            }
        }
        if key.is_some_and(|key| agent.key(key).is_ok()) {
            if let Ok(payload) = msg.decode(None, Some(i)) {
                assert_eq!(payload, PAYLOAD, "decoded a modified payload");
            }
        }
    }

    for c in 0..msg.header.counters().len() {
        if let Some(key) = key_for(&keys, msg.header.counters()[c].header.kid()) {
            let _ = msg.verify_counter(c, key, None);
        }
    }
});
