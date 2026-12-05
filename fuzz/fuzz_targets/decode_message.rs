#![no_main]
use cose::message::CoseMessage;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, bytes)) = data.split_first() else {
        return;
    };

    let mut msg = match selector % 4 {
        0 => CoseMessage::new_sign(),
        1 => CoseMessage::new_encrypt(),
        2 => CoseMessage::new_mac(),
        _ => match CoseMessage::new_from_bytes(bytes.to_vec()) {
            Ok(msg) => msg,
            Err(_) => return,
        },
    };

    let detached = match (selector >> 2) & 3 {
        0 => None,
        1 => Some(Vec::new()),
        _ => Some(b"payload".to_vec()),
    };

    msg.bytes = bytes.to_vec();
    let _ = msg.init_decoder(detached);
});
