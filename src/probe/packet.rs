//! Build probes and parse the replies they provoke.
//!
//! The parser only accepts packets that carry our flow fields back to us:
//! an ICMP time-exceeded or unreachable quoting our header, an ICMP echo
//! reply, or a TCP SYN-ACK/RST. Everything else is ignored, which matters
//! because a raw socket sees every ICMP error on the host, not just ours.
//!
//! Checksums are the standard internet checksum (one's complement of the
//! one's complement sum). A packet with the checksum filled in sums to zero,
//! and the tests use that as the oracle.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::model::Protocol;

/// Fields that identify one in-flight probe. The nonce is whichever header
/// field we varied and can still read in a minimal ICMP quotation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MatchKey {
    pub proto: Protocol,
    pub src_port: u16,
    pub dst_port: u16,
    pub nonce: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeSpec {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub ttl: u8,
    pub proto: Protocol,
    pub src_port: u16,
    pub dst_port: u16,
    pub nonce: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuiltPacket {
    /// Full IPv4 datagram, header included.
    V4(Vec<u8>),
    /// Transport segment only. `protocol` is the IPv6 next-header value.
    V6 { protocol: i32, bytes: Vec<u8> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedProbe {
    pub packet: BuiltPacket,
    pub key: MatchKey,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedReply {
    pub from: IpAddr,
    pub key: MatchKey,
    /// When false, `key.nonce` is a placeholder and the engine may fall back
    /// to "the single probe in flight for this flow".
    pub nonce_reliable: bool,
    /// Stop increasing TTL. Echo replies, port-unreachable, and TCP answers
    /// mean this address is the end of the path.
    pub reached: bool,
}

pub fn build(spec: &ProbeSpec) -> Option<EncodedProbe> {
    if spec.src.is_ipv4() != spec.dst.is_ipv4() {
        return None;
    }
    if spec.src.is_ipv4() {
        build_v4(spec)
    } else {
        build_v6(spec)
    }
}

/// Parse a buffer from an IPv4 raw socket (the buffer starts with the IPv4 header).
pub fn parse_ipv4(buf: &[u8]) -> Option<ParsedReply> {
    if buf.len() < 20 {
        return None;
    }
    let ihl = usize::from(buf[0] & 0x0f) * 4;
    if ihl < 20 || buf.len() < ihl {
        return None;
    }
    let from = IpAddr::V4(Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]));
    match buf[9] {
        1 => parse_icmp_v4(from, &buf[ihl..]),
        6 => parse_tcp_segment(from, &buf[ihl..]),
        _ => None,
    }
}

/// Parse an ICMPv6 datagram as delivered by a raw ICMPv6 socket (no IPv6 header).
pub fn parse_ipv6_icmp(buf: &[u8], from: IpAddr) -> Option<ParsedReply> {
    if buf.len() < 8 {
        return None;
    }
    let typ = buf[0];
    let code = buf[1];
    match typ {
        129 => {
            let id = rd16(buf, 4)?;
            let seq = rd16(buf, 6)?;
            Some(ParsedReply {
                from,
                key: MatchKey {
                    proto: Protocol::Icmp,
                    src_port: id,
                    dst_port: 0,
                    nonce: seq,
                },
                nonce_reliable: true,
                reached: true,
            })
        }
        // 3 = time exceeded, 1 = destination unreachable.
        3 | 1 => parse_quoted_v6(from, &buf[8..], typ, code),
        _ => None,
    }
}

/// Parse a TCP segment from a raw TCP socket. IPv4 callers pass the slice
/// after the IP header; IPv6 raw sockets already start at the segment.
pub fn parse_tcp_segment(from: IpAddr, tcp: &[u8]) -> Option<ParsedReply> {
    if tcp.len() < 20 {
        return None;
    }
    let src_port = rd16(tcp, 0)?;
    let dst_port = rd16(tcp, 2)?;
    let flags = tcp[13];
    let syn = flags & 0x02 != 0;
    let ack = flags & 0x10 != 0;
    let rst = flags & 0x04 != 0;
    // Our own outgoing SYN can be copied to the raw socket. It is not a reply.
    if syn && !ack && !rst {
        return None;
    }
    if !ack && !rst && !syn {
        return None;
    }
    let (nonce, reliable) = if ack && tcp.len() >= 12 {
        let ack_num = rd32(tcp, 8)?;
        if ack_num == 0 {
            (0, false)
        } else {
            ((ack_num - 1) as u16, true)
        }
    } else {
        (0, false)
    };
    Some(ParsedReply {
        from,
        // The reply swaps ports relative to the probe we sent.
        key: MatchKey {
            proto: Protocol::Tcp,
            src_port: dst_port,
            dst_port: src_port,
            nonce,
        },
        nonce_reliable: reliable,
        reached: true,
    })
}

fn build_v4(spec: &ProbeSpec) -> Option<EncodedProbe> {
    let src = match spec.src {
        IpAddr::V4(v) => v,
        IpAddr::V6(_) => return None,
    };
    let dst = match spec.dst {
        IpAddr::V4(v) => v,
        IpAddr::V6(_) => return None,
    };
    match spec.proto {
        Protocol::Udp => {
            let (segment, checksum) =
                udp_segment(spec.src_port, spec.dst_port, spec.nonce, |seg| {
                    udp_checksum_v4(src, dst, seg)
                });
            // Constant IP id per flow. The checksum is the visible nonce.
            let packet = ipv4_packet(src, dst, spec.ttl, 17, spec.src_port, &segment);
            Some(EncodedProbe {
                packet: BuiltPacket::V4(packet),
                key: MatchKey {
                    proto: Protocol::Udp,
                    src_port: spec.src_port,
                    dst_port: spec.dst_port,
                    nonce: checksum,
                },
            })
        }
        Protocol::Tcp => {
            let segment = tcp_syn(spec.src_port, spec.dst_port, spec.nonce, |seg| {
                tcp_checksum_v4(src, dst, seg)
            });
            let packet = ipv4_packet(src, dst, spec.ttl, 6, spec.src_port, &segment);
            Some(EncodedProbe {
                packet: BuiltPacket::V4(packet),
                key: MatchKey {
                    proto: Protocol::Tcp,
                    src_port: spec.src_port,
                    dst_port: spec.dst_port,
                    nonce: spec.nonce,
                },
            })
        }
        Protocol::Icmp => {
            let segment = icmp_echo(8, spec.src_port, spec.nonce, None);
            let packet = ipv4_packet(src, dst, spec.ttl, 1, spec.src_port, &segment);
            Some(EncodedProbe {
                packet: BuiltPacket::V4(packet),
                key: MatchKey {
                    proto: Protocol::Icmp,
                    src_port: spec.src_port,
                    dst_port: 0,
                    nonce: spec.nonce,
                },
            })
        }
    }
}

fn build_v6(spec: &ProbeSpec) -> Option<EncodedProbe> {
    let src = match spec.src {
        IpAddr::V6(v) => v,
        IpAddr::V4(_) => return None,
    };
    let dst = match spec.dst {
        IpAddr::V6(v) => v,
        IpAddr::V4(_) => return None,
    };
    match spec.proto {
        Protocol::Udp => {
            let (segment, checksum) =
                udp_segment(spec.src_port, spec.dst_port, spec.nonce, |seg| {
                    udp_checksum_v6(src, dst, seg)
                });
            Some(EncodedProbe {
                packet: BuiltPacket::V6 {
                    protocol: 17,
                    bytes: segment,
                },
                key: MatchKey {
                    proto: Protocol::Udp,
                    src_port: spec.src_port,
                    dst_port: spec.dst_port,
                    nonce: checksum,
                },
            })
        }
        Protocol::Tcp => {
            let segment = tcp_syn(spec.src_port, spec.dst_port, spec.nonce, |seg| {
                tcp_checksum_v6(src, dst, seg)
            });
            Some(EncodedProbe {
                packet: BuiltPacket::V6 {
                    protocol: 6,
                    bytes: segment,
                },
                key: MatchKey {
                    proto: Protocol::Tcp,
                    src_port: spec.src_port,
                    dst_port: spec.dst_port,
                    nonce: spec.nonce,
                },
            })
        }
        Protocol::Icmp => {
            // Checksum left at zero: the kernel fills ICMPv6 checksums on raw sockets.
            let segment = icmp_echo(128, spec.src_port, spec.nonce, None);
            Some(EncodedProbe {
                packet: BuiltPacket::V6 {
                    protocol: 58,
                    bytes: segment,
                },
                key: MatchKey {
                    proto: Protocol::Icmp,
                    src_port: spec.src_port,
                    dst_port: 0,
                    nonce: spec.nonce,
                },
            })
        }
    }
}

fn parse_icmp_v4(from: IpAddr, icmp: &[u8]) -> Option<ParsedReply> {
    if icmp.len() < 8 {
        return None;
    }
    let typ = icmp[0];
    let code = icmp[1];
    match typ {
        0 => {
            let id = rd16(icmp, 4)?;
            let seq = rd16(icmp, 6)?;
            Some(ParsedReply {
                from,
                key: MatchKey {
                    proto: Protocol::Icmp,
                    src_port: id,
                    dst_port: 0,
                    nonce: seq,
                },
                nonce_reliable: true,
                reached: true,
            })
        }
        11 | 3 => parse_quoted_v4(from, &icmp[8..], typ, code),
        _ => None,
    }
}

fn parse_quoted_v4(from: IpAddr, inner: &[u8], typ: u8, code: u8) -> Option<ParsedReply> {
    if inner.len() < 20 {
        return None;
    }
    let ihl = usize::from(inner[0] & 0x0f) * 4;
    if ihl < 20 || inner.len() < ihl {
        return None;
    }
    let proto = inner[9];
    let inner_dst = IpAddr::V4(Ipv4Addr::new(inner[16], inner[17], inner[18], inner[19]));
    // Port unreachable, or the error came back from the address we probed.
    let reached = from == inner_dst || (typ == 3 && code == 3);
    let transport = &inner[ihl..];
    match proto {
        17 => udp_key_from_header(from, transport, reached),
        6 => tcp_key_from_quote(from, transport, reached),
        1 => icmp_key_from_quote(from, transport, reached),
        _ => None,
    }
}

fn parse_quoted_v6(from: IpAddr, inner: &[u8], typ: u8, code: u8) -> Option<ParsedReply> {
    if inner.len() < 40 || inner[0] >> 4 != 6 {
        return None;
    }
    let next = inner[6];
    let mut dst_octets = [0u8; 16];
    dst_octets.copy_from_slice(&inner[24..40]);
    let inner_dst = IpAddr::V6(Ipv6Addr::from(dst_octets));
    let reached = from == inner_dst || (typ == 1 && code == 4);
    let transport = &inner[40..];
    match next {
        17 => udp_key_from_header(from, transport, reached),
        6 => tcp_key_from_quote(from, transport, reached),
        58 => icmp_key_from_quote(from, transport, reached),
        _ => None,
    }
}

fn udp_key_from_header(from: IpAddr, udp: &[u8], reached: bool) -> Option<ParsedReply> {
    if udp.len() < 8 {
        return None;
    }
    Some(ParsedReply {
        from,
        key: MatchKey {
            proto: Protocol::Udp,
            src_port: rd16(udp, 0)?,
            dst_port: rd16(udp, 2)?,
            nonce: rd16(udp, 6)?,
        },
        nonce_reliable: true,
        reached,
    })
}

fn tcp_key_from_quote(from: IpAddr, tcp: &[u8], reached: bool) -> Option<ParsedReply> {
    // The first eight bytes are ports + sequence. That is all a minimal
    // quotation guarantees, and it is enough: the sequence is our nonce.
    if tcp.len() < 8 {
        return None;
    }
    let seq = rd32(tcp, 4)?;
    Some(ParsedReply {
        from,
        key: MatchKey {
            proto: Protocol::Tcp,
            src_port: rd16(tcp, 0)?,
            dst_port: rd16(tcp, 2)?,
            nonce: seq as u16,
        },
        nonce_reliable: true,
        reached,
    })
}

fn icmp_key_from_quote(from: IpAddr, icmp: &[u8], reached: bool) -> Option<ParsedReply> {
    if icmp.len() < 8 {
        return None;
    }
    Some(ParsedReply {
        from,
        key: MatchKey {
            proto: Protocol::Icmp,
            src_port: rd16(icmp, 4)?,
            dst_port: 0,
            nonce: rd16(icmp, 6)?,
        },
        nonce_reliable: true,
        reached,
    })
}

fn ipv4_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ttl: u8,
    proto: u8,
    id: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = vec![0u8; 20 + payload.len()];
    pkt[0] = 0x45;
    let total = pkt.len() as u16;
    pkt[2..4].copy_from_slice(&total.to_be_bytes());
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF, offset 0
    pkt[8] = ttl;
    pkt[9] = proto;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let sum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&sum.to_be_bytes());
    pkt[20..].copy_from_slice(payload);
    pkt
}

fn udp_segment(
    src_port: u16,
    dst_port: u16,
    nonce: u16,
    checksum_of: impl FnOnce(&[u8]) -> u16,
) -> (Vec<u8>, u16) {
    // Two-byte nonce plus a short marker so the payload is never empty.
    let payload = [nonce.to_be_bytes()[0], nonce.to_be_bytes()[1], b'P', b'W'];
    let mut seg = vec![0u8; 8 + payload.len()];
    seg[0..2].copy_from_slice(&src_port.to_be_bytes());
    seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
    let len = seg.len() as u16;
    seg[4..6].copy_from_slice(&len.to_be_bytes());
    seg[8..].copy_from_slice(&payload);
    let mut sum = checksum_of(&seg);
    if sum == 0 {
        // Zero means "no checksum" in IPv4 UDP. Send the alternative all-ones.
        sum = 0xffff;
    }
    seg[6..8].copy_from_slice(&sum.to_be_bytes());
    (seg, sum)
}

fn tcp_syn(
    src_port: u16,
    dst_port: u16,
    nonce: u16,
    checksum_of: impl FnOnce(&[u8]) -> u16,
) -> Vec<u8> {
    let mut seg = vec![0u8; 20];
    seg[0..2].copy_from_slice(&src_port.to_be_bytes());
    seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
    seg[4..8].copy_from_slice(&u32::from(nonce).to_be_bytes());
    seg[12] = 5 << 4; // data offset, 20 bytes
    seg[13] = 0x02; // SYN
    seg[14..16].copy_from_slice(&1024u16.to_be_bytes());
    let sum = checksum_of(&seg);
    seg[16..18].copy_from_slice(&sum.to_be_bytes());
    seg
}

fn icmp_echo(typ: u8, id: u16, seq: u16, pseudo: Option<fn(&[u8]) -> u16>) -> Vec<u8> {
    let mut seg = vec![0u8; 8];
    seg[0] = typ;
    seg[4..6].copy_from_slice(&id.to_be_bytes());
    seg[6..8].copy_from_slice(&seq.to_be_bytes());
    if let Some(f) = pseudo {
        let sum = f(&seg);
        seg[2..4].copy_from_slice(&sum.to_be_bytes());
    } else if typ == 8 {
        let sum = internet_checksum(&seg);
        seg[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    seg
}

fn udp_checksum_v4(src: Ipv4Addr, dst: Ipv4Addr, segment: &[u8]) -> u16 {
    checksum_pseudo_v4(src, dst, 17, segment)
}

fn tcp_checksum_v4(src: Ipv4Addr, dst: Ipv4Addr, segment: &[u8]) -> u16 {
    checksum_pseudo_v4(src, dst, 6, segment)
}

fn udp_checksum_v6(src: Ipv6Addr, dst: Ipv6Addr, segment: &[u8]) -> u16 {
    checksum_pseudo_v6(src, dst, 17, segment)
}

fn tcp_checksum_v6(src: Ipv6Addr, dst: Ipv6Addr, segment: &[u8]) -> u16 {
    checksum_pseudo_v6(src, dst, 6, segment)
}

fn checksum_pseudo_v4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, segment: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(12 + segment.len());
    buf.extend_from_slice(&src.octets());
    buf.extend_from_slice(&dst.octets());
    buf.push(0);
    buf.push(proto);
    buf.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    buf.extend_from_slice(segment);
    internet_checksum(&buf)
}

fn checksum_pseudo_v6(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, segment: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(40 + segment.len());
    buf.extend_from_slice(&src.octets());
    buf.extend_from_slice(&dst.octets());
    buf.extend_from_slice(&(segment.len() as u32).to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0]);
    buf.push(proto);
    buf.extend_from_slice(segment);
    internet_checksum(&buf)
}

/// Internet checksum. Returns 0 for a buffer whose checksum field is already valid.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for chunk in chunks.by_ref() {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&b) = chunks.remainder().first() {
        sum += u32::from(b) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn rd16(buf: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*buf.get(at)?, *buf.get(at + 1)?]))
}

fn rd32(buf: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes([
        *buf.get(at)?,
        *buf.get(at + 1)?,
        *buf.get(at + 2)?,
        *buf.get(at + 3)?,
    ]))
}

/// Test helper and the shape a router quotes back: IPv6 header + segment.
pub fn ipv6_header(src: Ipv6Addr, dst: Ipv6Addr, next: u8, payload_len: u16, hop: u8) -> [u8; 40] {
    let mut h = [0u8; 40];
    h[0] = 0x60;
    h[4..6].copy_from_slice(&payload_len.to_be_bytes());
    h[6] = next;
    h[7] = hop;
    h[8..24].copy_from_slice(&src.octets());
    h[24..40].copy_from_slice(&dst.octets());
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(proto: Protocol, nonce: u16) -> ProbeSpec {
        ProbeSpec {
            src: "192.0.2.10".parse().unwrap(),
            dst: "192.0.2.55".parse().unwrap(),
            ttl: 7,
            proto,
            src_port: 50001,
            dst_port: if proto == Protocol::Icmp { 0 } else { 33434 },
            nonce,
        }
    }

    #[test]
    fn ipv4_header_checksum_validates() {
        let encoded = build(&spec(Protocol::Udp, 7)).unwrap();
        let BuiltPacket::V4(pkt) = &encoded.packet else {
            panic!("expected v4");
        };
        assert_eq!(internet_checksum(&pkt[..20]), 0);
        // IP id is the flow's source port, not the per-TTL nonce.
        assert_eq!(u16::from_be_bytes([pkt[4], pkt[5]]), 50001);
        assert_eq!(pkt[8], 7);
    }

    #[test]
    fn udp_time_exceeded_round_trips_the_match_key() {
        let encoded = build(&spec(Protocol::Udp, 99)).unwrap();
        let BuiltPacket::V4(inner) = &encoded.packet else {
            panic!("v4");
        };
        let wrapped = wrap_v4_icmp(11, 0, "198.51.100.1".parse().unwrap(), inner);
        let parsed = parse_ipv4(&wrapped).unwrap();
        assert_eq!(parsed.key, encoded.key);
        assert!(!parsed.reached);
        assert_eq!(parsed.from, "198.51.100.1".parse::<IpAddr>().unwrap());
        // A second nonce must move the checksum, or replies would alias.
        let other = build(&spec(Protocol::Udp, 100)).unwrap();
        assert_ne!(encoded.key.nonce, other.key.nonce);
        assert_eq!(encoded.key.src_port, other.key.src_port);
    }

    #[test]
    fn tcp_quote_uses_the_sequence_nonce() {
        let encoded = build(&spec(Protocol::Tcp, 0x1234)).unwrap();
        let BuiltPacket::V4(inner) = &encoded.packet else {
            panic!("v4");
        };
        let wrapped = wrap_v4_icmp(11, 0, "203.0.113.10".parse().unwrap(), inner);
        let parsed = parse_ipv4(&wrapped).unwrap();
        assert_eq!(parsed.key.nonce, 0x1234);
        assert_eq!(parsed.key.proto, Protocol::Tcp);
        assert!(!parsed.reached);
    }

    #[test]
    fn icmp_echo_and_time_exceeded_share_the_identifier() {
        let encoded = build(&spec(Protocol::Icmp, 4)).unwrap();
        let BuiltPacket::V4(inner) = &encoded.packet else {
            panic!("v4");
        };
        let exceeded = wrap_v4_icmp(11, 0, "192.0.2.1".parse().unwrap(), inner);
        let parsed = parse_ipv4(&exceeded).unwrap();
        assert_eq!(parsed.key, encoded.key);
        assert!(!parsed.reached);

        // Echo reply from the destination: no quoted packet, id+seq in the header.
        let mut reply_icmp = icmp_echo(0, 50001, 4, None);
        // type 0 with a checksum computed over the echo header.
        let sum = internet_checksum(&reply_icmp);
        reply_icmp[2..4].copy_from_slice(&sum.to_be_bytes());
        let pkt = ipv4_packet(
            "192.0.2.55".parse().unwrap(),
            "192.0.2.10".parse().unwrap(),
            64,
            1,
            1,
            &reply_icmp,
        );
        let parsed = parse_ipv4(&pkt).unwrap();
        assert!(parsed.reached);
        assert_eq!(parsed.key.nonce, 4);
        assert_eq!(parsed.key.src_port, 50001);
    }

    #[test]
    fn port_unreachable_marks_the_destination_reached() {
        let encoded = build(&spec(Protocol::Udp, 3)).unwrap();
        let BuiltPacket::V4(inner) = &encoded.packet else {
            panic!("v4");
        };
        let wrapped = wrap_v4_icmp(3, 3, "192.0.2.55".parse().unwrap(), inner);
        let parsed = parse_ipv4(&wrapped).unwrap();
        assert!(parsed.reached);
        assert_eq!(parsed.key, encoded.key);
    }

    #[test]
    fn ipv6_udp_quote_round_trips() {
        let spec = ProbeSpec {
            src: "2001:db8::10".parse().unwrap(),
            dst: "2001:db8::55".parse().unwrap(),
            ttl: 5,
            proto: Protocol::Udp,
            src_port: 50002,
            dst_port: 33434,
            nonce: 42,
        };
        let encoded = build(&spec).unwrap();
        let BuiltPacket::V6 { protocol, bytes } = &encoded.packet else {
            panic!("v6");
        };
        assert_eq!(*protocol, 17);
        let header = ipv6_header(
            "2001:db8::10".parse().unwrap(),
            "2001:db8::55".parse().unwrap(),
            17,
            bytes.len() as u16,
            1,
        );
        let mut quoted = header.to_vec();
        quoted.extend_from_slice(bytes);
        let mut icmp = vec![0u8; 8 + quoted.len()];
        icmp[0] = 3; // time exceeded
        icmp[8..].copy_from_slice(&quoted);
        let parsed = parse_ipv6_icmp(&icmp, "2001:db8::1".parse().unwrap()).unwrap();
        assert_eq!(parsed.key, encoded.key);
        assert!(!parsed.reached);
    }

    #[test]
    fn tcp_synack_nonce_is_ack_minus_one_and_outgoing_syn_is_ignored() {
        let mut syn = tcp_syn(50001, 443, 9, |_| 0);
        assert!(parse_tcp_segment("192.0.2.55".parse().unwrap(), &syn).is_none());
        // Turn it into a SYN-ACK from the peer: swap ports, set ACK = nonce+1.
        syn[0..2].copy_from_slice(&443u16.to_be_bytes());
        syn[2..4].copy_from_slice(&50001u16.to_be_bytes());
        syn[4..8].copy_from_slice(&0u32.to_be_bytes());
        syn[8..12].copy_from_slice(&10u32.to_be_bytes());
        syn[13] = 0x12;
        let parsed = parse_tcp_segment("192.0.2.55".parse().unwrap(), &syn).unwrap();
        assert_eq!(parsed.key.src_port, 50001);
        assert_eq!(parsed.key.dst_port, 443);
        assert_eq!(parsed.key.nonce, 9);
        assert!(parsed.reached);
    }

    fn wrap_v4_icmp(typ: u8, code: u8, hop: Ipv4Addr, inner: &[u8]) -> Vec<u8> {
        let mut icmp = vec![0u8; 8 + inner.len()];
        icmp[0] = typ;
        icmp[1] = code;
        icmp[8..].copy_from_slice(inner);
        let sum = internet_checksum(&icmp);
        icmp[2..4].copy_from_slice(&sum.to_be_bytes());
        ipv4_packet(hop, "192.0.2.10".parse().unwrap(), 64, 1, 1, &icmp)
    }
}
