//! The shared protocol vectors (tests/vectors/v4.json, written by satmux.py): the same bytes as
//! the Python relay and the Swift client.

use satmux_core::frame::{decode_all, Frame};
use satmux_core::handshake::*;
use satmux_core::Profile;
use serde_json::Value;

fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/vectors/v4.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("tests/vectors/v4.json")).unwrap()
}

fn h(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn arr<const N: usize>(v: &Value) -> [u8; N] {
    h(v).try_into().unwrap()
}

#[test]
fn v4_handshake() {
    let v = vectors();
    let (psk, nonce, sid, cert) = (
        h(&v["psk"]),
        arr::<32>(&v["server_nonce"]),
        arr::<16>(&v["session_id"]),
        arr::<32>(&v["cert_sha256"]),
    );
    assert_eq!(
        v4_client_hello(&psk, &nonce, 0, &sid, &cert),
        h(&v["client_hello_flags0"])
    );
    assert_eq!(
        v4_client_hello(&psk, &nonce, FLAG_PACKET, &sid, &cert),
        h(&v["client_hello_flags1"])
    );
    assert_eq!(
        v4_server_mac(&psk, &nonce, &sid, &cert).to_vec(),
        h(&v["server_mac"])
    );
}

#[test]
fn v5_handshake() {
    let v = vectors();
    let (psk, sid, cert) = (
        h(&v["psk"]),
        arr::<16>(&v["session_id"]),
        arr::<32>(&v["cert_sha256"]),
    );
    let v5 = &v["v5"];
    let (ts, cnonce) = (v5["time"].as_u64().unwrap(), arr::<16>(&v5["client_nonce"]));
    assert_eq!(
        v5_client_hello(&psk, FLAG_PACKET, &sid, &cert, ts, &cnonce),
        h(&v5["client_hello_flags1"])
    );
    assert_eq!(
        v5_server_mac(&psk, &cnonce, &sid, &cert).to_vec(),
        h(&v5["server_mac"])
    );
}

#[test]
fn frames() {
    let v = vectors();
    let mut stream = Vec::new();
    let mut expected = Vec::new();
    for f in v["frames"].as_array().unwrap() {
        let frame = Frame::new(
            f["type"].as_u64().unwrap() as u8,
            f["sid"].as_u64().unwrap() as u32,
            h(&f["payload"]),
        );
        assert_eq!(frame.encode().unwrap(), h(&f["wire"]));
        stream.extend(h(&f["wire"]));
        expected.push(frame);
    }
    assert_eq!(decode_all(&mut stream), expected);
    assert!(stream.is_empty());
}

#[test]
fn profiles() {
    let v = vectors();
    for p in v["profiles"].as_array().unwrap() {
        let prof = Profile::parse(p["uri"].as_str().unwrap()).unwrap();
        assert_eq!(prof.host, p["host"].as_str().unwrap());
        assert_eq!(prof.port as u64, p["port"].as_u64().unwrap());
        assert_eq!(prof.name, p["name"].as_str().unwrap());
        assert_eq!(prof.proto as u64, p["proto"].as_u64().unwrap());
        let alt: Vec<u64> = p["alt_ports"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_u64().unwrap())
            .collect();
        assert_eq!(
            prof.alt_ports.iter().map(|x| *x as u64).collect::<Vec<_>>(),
            alt
        );
        assert_eq!(prof.kd, p["kd"].as_bool().unwrap_or(false));
        if let Some(relays) = p["relays"].as_array() {
            assert_eq!(prof.relays.len(), relays.len());
            for (got, want) in prof.relays.iter().zip(relays) {
                assert_eq!(got.host, want["host"].as_str().unwrap());
                assert_eq!(got.port as u64, want["port"].as_u64().unwrap());
                assert_eq!(got.pin.to_vec(), h(&want["pin"]));
            }
        }
        if let Some(keys) = p["relay_keys"].as_object() {
            for ep in prof.endpoints() {
                assert_eq!(ep.psk, h(&keys[&ep.host]), "relay key for {}", ep.host);
            }
        }
    }
}
