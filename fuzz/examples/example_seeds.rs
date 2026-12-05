use std::convert::TryFrom;
use std::path::{Path, PathBuf};
use std::{env, fs};

use base64::{
    alphabet,
    engine::{GeneralPurpose, GeneralPurposeConfig},
    Engine,
};
use cose::keys::{self, CoseKey, CoseKeySet};
use serde_json::Value;

const PAYLOAD: &[u8] = b"This is the content.";
const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/corpus/decode_verify");
const CUSTOM: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/custom-examples");

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn main() -> Result<()> {
    let examples = env::args()
        .nth(1)
        .ok_or("usage: example_seeds <path to Examples>")?;
    fs::create_dir_all(DIR)?;
    let mut written = 0;
    for dir in [Path::new(&examples), Path::new(CUSTOM)] {
        let mut files = Vec::new();
        collect_json(dir, &mut files)?;
        for file in files {
            written += write_seed(dir, &file)?;
        }
    }
    println!("{written} seeds written to {DIR}");
    Ok(())
}

fn write_seed(dir: &Path, file: &Path) -> Result<usize> {
    let Ok(vector) = serde_json::from_str::<Value>(&fs::read_to_string(&file)?) else {
        return Ok(0);
    };
    let Some(Ok(message)) = vector["output"]["cbor"].as_str().map(hex::decode) else {
        return Ok(0);
    };
    if payload(&vector["input"]).as_deref() != Some(PAYLOAD) {
        return Ok(0);
    }

    let mut found = Vec::new();
    collect_keys(&vector["input"], &mut found);
    let mut keys = CoseKeySet::new();
    for json in found {
        if let Some(key) = cose_key(json) {
            keys.add_key(key);
        }
    }

    if keys.encode().is_err() {
        return Ok(0);
    }

    let Ok(len) = u16::try_from(keys.bytes.len()) else {
        return Ok(0);
    };

    let mut seed = len.to_be_bytes().to_vec();
    seed.extend_from_slice(&keys.bytes);
    seed.extend_from_slice(&message);

    let source = dir.file_name().unwrap_or_default().to_string_lossy();
    let path = file.strip_prefix(dir)?.with_extension("");
    let name = format!("{source}_{}", path.display()).replace("/", "_");
    fs::write(format!("{DIR}/{name}"), seed)?;
    Ok(1)
}

fn collect_json(dir: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_json(&path, files)?;
        } else if path.extension().map_or(false, |ext| ext == "json") {
            files.push(path);
        }
    }
    Ok(())
}

fn payload(input: &Value) -> Option<Vec<u8>> {
    match input["plaintext_hex"].as_str() {
        Some(text) => hex::decode(text).ok(),
        None => input["plaintext"]
            .as_str()
            .map(|text| text.as_bytes().to_vec()),
    }
}

fn collect_keys<'a>(value: &'a Value, found: &mut Vec<&'a Value>) {
    match value {
        Value::Object(map) => {
            for (name, value) in map.iter() {
                if name == "key" || name == "sender_key" {
                    found.push(value);
                } else {
                    collect_keys(value, found);
                }
            }
        }
        Value::Array(list) => list.iter().for_each(|value| collect_keys(value, found)),
        _ => {}
    }
}

type Setter = fn(&mut CoseKey, Vec<u8>);

static KEY_FIELDS: [(&str, Setter); 4] = [
    ("x", CoseKey::set_x),
    ("y", CoseKey::set_y),
    ("d", CoseKey::set_d),
    ("k", CoseKey::set_k),
];

static RSA_FIELDS: [(&str, Setter); 8] = [
    ("n", CoseKey::set_n),
    ("e", CoseKey::set_e),
    ("d", CoseKey::set_rsa_d),
    ("p", CoseKey::set_p),
    ("q", CoseKey::set_q),
    ("dP", CoseKey::set_dp),
    ("dQ", CoseKey::set_dq),
    ("qi", CoseKey::set_qinv),
];

fn cose_key(json: &Value) -> Option<CoseKey> {
    let (kty, fields) = match json["kty"].as_str()? {
        "EC" | "EC2" => (keys::EC2, &KEY_FIELDS[..]),
        "OKP" => (keys::OKP, &KEY_FIELDS[..]),
        "oct" => (keys::SYMMETRIC, &KEY_FIELDS[..]),
        "RSA" => (keys::RSA, &RSA_FIELDS[..]),
        _ => return None,
    };

    let mut key = CoseKey::new();
    key.set_kty(kty);
    if let Some(kid) = json["kid"].as_str() {
        key.set_kid(kid.as_bytes().to_vec());
    }

    if let Some(crv) = json["crv"].as_str() {
        key.set_crv(match crv {
            "P-256" => keys::P_256,
            "P-384" => keys::P_384,
            "P-521" => keys::P_521,
            "secp256k1" => keys::SECP256K1,
            "X25519" => keys::X25519,
            "X448" => keys::X448,
            "Ed25519" => keys::ED25519,
            "Ed448" => keys::ED448,
            _ => return None,
        });
    }

    for &(name, set) in fields {
        let bytes = match json[name].as_str() {
            Some(text) => base64url(text)?,
            None => match json[format!("{name}_hex").as_str()].as_str() {
                Some(text) => hex::decode(text).ok()?,
                None => continue,
            },
        };
        set(&mut key, bytes);
    }
    Some(key)
}

fn base64url(v: &str) -> Option<Vec<u8>> {
    let mut out = v.to_string();
    out = out.replace("-", "+");
    out = out.replace("_", "/");
    let pad = out.len() % 4;
    if pad == 2 {
        out += "==";
    } else if pad == 3 {
        out += "=";
    }
    let config = GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true);
    let engine = GeneralPurpose::new(&alphabet::STANDARD, config);
    engine.decode(out).ok()
}
