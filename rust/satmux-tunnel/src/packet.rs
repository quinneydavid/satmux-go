//! IP packet helpers: the flow hash that keeps one flow on one carrier, and the reset that turns
//! an IPv6 TCP connect away at once (IPv6 is routed into the tunnel only so it cannot leak).

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    for b in data {
        c ^= *b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xedb8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}

/// Both directions of a flow hash alike (the same as satmux.py's flow_hash and the Swift core).
pub fn flow_hash(p: &[u8]) -> u32 {
    if p.len() < 20 || p[0] >> 4 != 4 {
        return 0;
    }
    let ihl = (p[0] & 0x0f) as usize * 4;
    let proto = p[9];
    let ports: &[u8] = if proto == 6 || proto == 17 {
        p.get(ihl..ihl + 4).unwrap_or(&[])
    } else {
        &[]
    };
    let mut a = p[12..16].to_vec();
    a.extend_from_slice(ports.get(..2).unwrap_or(&[]));
    let mut b = p[16..20].to_vec();
    b.extend_from_slice(ports.get(2..4).unwrap_or(&[]));
    let (x, y) = if a <= b { (a, b) } else { (b, a) };
    let mut buf = vec![proto];
    buf.extend(x);
    buf.extend(y);
    crc32(&buf)
}

fn checksum(data: &[u8]) -> u16 {
    let mut s: u32 = 0;
    for ch in data.chunks(2) {
        s += if ch.len() == 2 {
            u16::from_be_bytes([ch[0], ch[1]]) as u32
        } else {
            (ch[0] as u32) << 8
        };
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

/// A TCP RST|ACK answering an IPv6 SYN, so the app falls back to IPv4 at once.
pub fn ipv6_reject(p: &[u8]) -> Option<Vec<u8>> {
    if p.len() < 60 || p[0] >> 4 != 6 || p[6] != 6 {
        return None;
    }
    let tcp = &p[40..];
    let flags = tcp[13];
    if flags & 0x02 == 0 || flags & 0x10 != 0 {
        return None;
    }
    let ack = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]).wrapping_add(1);
    let mut reply = vec![tcp[2], tcp[3], tcp[0], tcp[1], 0, 0, 0, 0];
    reply.extend_from_slice(&ack.to_be_bytes());
    reply.extend_from_slice(&[0x50, 0x14, 0, 0, 0, 0, 0, 0]);
    let (src, dst) = (&p[24..40], &p[8..24]);
    let mut pseudo = src.to_vec();
    pseudo.extend_from_slice(dst);
    pseudo.extend_from_slice(&[0, 0, 0, reply.len() as u8, 0, 0, 0, 6]);
    pseudo.extend_from_slice(&reply);
    let sum = checksum(&pseudo);
    reply[16..18].copy_from_slice(&sum.to_be_bytes());
    let mut out = vec![0x60, 0, 0, 0, 0, reply.len() as u8, 6, 64];
    out.extend_from_slice(src);
    out.extend_from_slice(dst);
    out.extend(reply);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_and_symmetry() {
        assert_eq!(crc32(b"123456789"), 0xcbf43926);
        let mut a = vec![
            0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 0, 0, 2, 8, 8, 8, 8,
        ];
        a.extend_from_slice(&[0x30, 0x39, 0x01, 0xbb, 0, 0, 0, 0]);
        let mut b = a.clone();
        b[12..16].copy_from_slice(&[8, 8, 8, 8]);
        b[16..20].copy_from_slice(&[10, 0, 0, 2]);
        b[20..24].copy_from_slice(&[0x01, 0xbb, 0x30, 0x39]);
        assert_eq!(flow_hash(&a), flow_hash(&b));
    }

    #[test]
    fn rejects_ipv6_syn_only() {
        let mut syn = vec![0x60, 0, 0, 0, 0, 20, 6, 64];
        syn.extend_from_slice(&[0xfd; 16]);
        syn.extend_from_slice(&[0x26; 16]);
        syn.extend_from_slice(&[
            0x30, 0x39, 0x01, 0xbb, 0, 0, 0, 7, 0, 0, 0, 0, 0x50, 0x02, 0, 0, 0, 0, 0, 0,
        ]);
        let r = ipv6_reject(&syn).unwrap();
        assert_eq!(&r[8..24], &[0x26; 16]);
        assert_eq!(r[40 + 13], 0x14);
        assert_eq!(&r[40 + 8..40 + 12], &8u32.to_be_bytes());
        let mut ack = syn.clone();
        ack[40 + 13] = 0x10;
        assert!(ipv6_reject(&ack).is_none());
    }
}
