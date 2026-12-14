//! Native ICMP Echo reply and ICMP Error / PMTUD packet builder.
//!
//! Handles IPv4/IPv6 Echo Requests in-place with zero heap allocation so
//! pure `mixed`/`system` TUN mode never needs to instantiate `smoltcp` for ping.

use crate::packet::{TX_POOL, checksum, partial_sum, write_ipv4_header, write_ipv6_header};
use crate::tcp_nat::{ChecksumUpdater, parse_ipv6_l4};
use smoltcp::wire::{Ipv4Packet, Ipv6Packet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const ICMPV4_PROTO: u8 = 1;
const ICMPV6_PROTO: u8 = 58;
const IPV4_MIN_PMTU_QUOTE: usize = 576 - 20 - 8;
const IPV6_MIN_PMTU_QUOTE: usize = 1280 - 40 - 8;

/// Rewrites an incoming IPv4 or IPv6 ICMP Echo Request in-place into an Echo Reply.
/// Returns `false` if the packet is not a valid unicast Echo Request.
pub(crate) fn try_handle_echo_reply(pkt: &mut Vec<u8>) -> bool {
    let Some(&first) = pkt.first() else {
        return false;
    };
    match first >> 4 {
        4 => try_echo_v4(pkt),
        6 => try_echo_v6(pkt),
        _ => false,
    }
}

fn try_echo_v4(pkt: &mut Vec<u8>) -> bool {
    if pkt.len() < 28 {
        return false;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 {
        return false;
    }
    let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if total_len < ihl + 8 || total_len > pkt.len() {
        return false;
    }
    if pkt[9] != ICMPV4_PROTO {
        return false;
    }
    // Reject fragmented ICMP Echo Requests.
    if (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff) != 0 {
        return false;
    }
    // ICMPv4 Echo Request: type = 8, code = 0.
    if pkt[ihl] != 8 || pkt[ihl + 1] != 0 {
        return false;
    }
    let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    if src_ip.is_multicast()
        || src_ip.is_broadcast()
        || src_ip.is_unspecified()
        || dst_ip.is_multicast()
        || dst_ip.is_broadcast()
    {
        return false;
    }
    let Ok(ip_pkt) = Ipv4Packet::new_checked(&pkt[..total_len]) else {
        return false;
    };
    if !ip_pkt.verify_checksum() {
        return false;
    }
    if checksum(&pkt[ihl..total_len], 0) != 0 {
        return false;
    }

    pkt.truncate(total_len);
    // Swap source and destination IPv4 addresses (IPv4 checksum invariant).
    let (src_slice, dst_slice) = pkt[12..20].split_at_mut(4);
    src_slice.swap_with_slice(dst_slice);

    // Reset TTL to 64 and update IPv4 header checksum.
    let old_ttl_proto = u16::from_be_bytes([pkt[8], pkt[9]]);
    pkt[8] = 64;
    let new_ttl_proto = u16::from_be_bytes([pkt[8], pkt[9]]);
    let old_ip_sum = u16::from_be_bytes([pkt[10], pkt[11]]);
    let mut ip_upd = ChecksumUpdater::new(old_ip_sum);
    ip_upd.sub_u16(old_ttl_proto);
    ip_upd.add_u16(new_ttl_proto);
    pkt[10..12].copy_from_slice(&ip_upd.finish().to_be_bytes());

    // Change ICMP type 8 -> 0 and update ICMP checksum incrementally.
    pkt[ihl] = 0;
    let old_icmp_sum = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    let mut icmp_upd = ChecksumUpdater::new(old_icmp_sum);
    icmp_upd.sub_u16(0x0800);
    icmp_upd.add_u16(0x0000);
    pkt[ihl + 2..ihl + 4].copy_from_slice(&icmp_upd.finish().to_be_bytes());
    true
}

fn try_echo_v6(pkt: &mut Vec<u8>) -> bool {
    if pkt.len() < 48 {
        return false;
    }
    let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let total_len = 40 + payload_len;
    if total_len < 48 || total_len > pkt.len() {
        return false;
    }
    if Ipv6Packet::new_checked(&pkt[..total_len]).is_err() {
        return false;
    }
    let Some((next_header, l4_offset)) = parse_ipv6_l4(pkt, total_len) else {
        return false;
    };
    if next_header != ICMPV6_PROTO || total_len < l4_offset + 8 {
        return false;
    }
    // ICMPv6 Echo Request: type = 128, code = 0.
    if pkt[l4_offset] != 128 || pkt[l4_offset + 1] != 0 {
        return false;
    }
    let mut src_bytes = [0u8; 16];
    let mut dst_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&pkt[8..24]);
    dst_bytes.copy_from_slice(&pkt[24..40]);
    let src_ip = Ipv6Addr::from(src_bytes);
    let dst_ip = Ipv6Addr::from(dst_bytes);
    if src_ip.is_multicast() || src_ip.is_unspecified() || dst_ip.is_multicast() {
        return false;
    }
    let icmp_len = total_len - l4_offset;
    let pseudo = partial_sum(&src_bytes)
        + partial_sum(&dst_bytes)
        + (icmp_len as u32)
        + u32::from(ICMPV6_PROTO);
    if checksum(&pkt[l4_offset..total_len], pseudo) != 0 {
        return false;
    }

    // Collapse any extension headers so the reply is a clean 40B IPv6 header + ICMPv6.
    if l4_offset > 40 {
        pkt.copy_within(l4_offset..total_len, 40);
        pkt[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
        pkt[6] = ICMPV6_PROTO;
        pkt.truncate(40 + icmp_len);
    } else {
        pkt.truncate(total_len);
    }

    // Swap source and destination IPv6 addresses (pseudo-header sum invariant).
    let (src_slice, dst_slice) = pkt[8..40].split_at_mut(16);
    src_slice.swap_with_slice(dst_slice);
    pkt[7] = 64; // Hop Limit
    pkt[40] = 129; // Echo Reply

    let old_icmp_sum = u16::from_be_bytes([pkt[42], pkt[43]]);
    let mut icmp_upd = ChecksumUpdater::new(old_icmp_sum);
    icmp_upd.sub_u16(0x8000);
    icmp_upd.add_u16(0x8100);
    pkt[42..44].copy_from_slice(&icmp_upd.finish().to_be_bytes());
    true
}

/// Builds an ICMPv4 `Fragmentation Needed` (Type 3, Code 4) or ICMPv6
/// `Packet Too Big` (Type 2, Code 0) error packet for `packet`, modeled on
/// `SagerNet/sing-tun`'s `BuildICMPError`.
#[allow(dead_code)]
pub(crate) fn build_packet_too_big(packet: &[u8], source: IpAddr, mtu: u32) -> Option<Vec<u8>> {
    let first = *packet.first()?;
    match (first >> 4, source) {
        (4, IpAddr::V4(src_v4)) => build_ptb_v4(packet, src_v4, mtu),
        (6, IpAddr::V6(src_v6)) => build_ptb_v6(packet, src_v6, mtu),
        _ => None,
    }
}

#[allow(dead_code)]
fn build_ptb_v4(packet: &[u8], source: Ipv4Addr, mtu: u32) -> Option<Vec<u8>> {
    if packet.len() < 20 {
        return None;
    }
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    if ihl < 20 || packet.len() < ihl {
        return None;
    }
    // Only generate ICMP errors for the first fragment (offset == 0).
    if (u16::from_be_bytes([packet[6], packet[7]]) & 0x1fff) != 0 {
        return None;
    }
    let orig_src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let orig_dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    if orig_src.is_multicast()
        || orig_src.is_broadcast()
        || orig_src.is_unspecified()
        || orig_dst.is_multicast()
        || orig_dst.is_broadcast()
    {
        return None;
    }
    // RFC 1812: never send an ICMP error in response to an ICMP error.
    if packet[9] == ICMPV4_PROTO && packet.len() > ihl && matches!(packet[ihl], 3 | 4 | 5 | 11 | 12)
    {
        return None;
    }

    let quote_len = packet.len().min(IPV4_MIN_PMTU_QUOTE);
    let icmp_len = 8 + quote_len;
    let total_len = 20 + icmp_len;
    let mut buf = TX_POOL.take(total_len);
    write_ipv4_header(
        &mut buf[..20],
        source.octets(),
        orig_src.octets(),
        ICMPV4_PROTO,
        icmp_len,
    );
    buf[20] = 3; // Destination Unreachable
    buf[21] = 4; // Fragmentation Needed and DF Set
    buf[22..24].copy_from_slice(&[0, 0]);
    buf[24..26].copy_from_slice(&[0, 0]); // unused
    let next_hop_mtu = mtu.min(u16::MAX as u32) as u16;
    buf[26..28].copy_from_slice(&next_hop_mtu.to_be_bytes());
    buf[28..total_len].copy_from_slice(&packet[..quote_len]);
    let sum = checksum(&buf[20..total_len], 0);
    buf[22..24].copy_from_slice(&sum.to_be_bytes());
    Some(buf)
}

#[allow(dead_code)]
fn build_ptb_v6(packet: &[u8], source: Ipv6Addr, mtu: u32) -> Option<Vec<u8>> {
    if packet.len() < 40 {
        return None;
    }
    let mut src_bytes = [0u8; 16];
    let mut dst_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&packet[8..24]);
    dst_bytes.copy_from_slice(&packet[24..40]);
    let orig_src = Ipv6Addr::from(src_bytes);
    let orig_dst = Ipv6Addr::from(dst_bytes);
    if orig_src.is_multicast() || orig_src.is_unspecified() || orig_dst.is_multicast() {
        return None;
    }
    // RFC 4443 §2.4: never send an ICMPv6 error in response to an ICMPv6 error (< 128).
    let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let total_orig = (40 + payload_len).min(packet.len());
    if let Some((next_header, l4_offset)) = parse_ipv6_l4(packet, total_orig)
        && next_header == ICMPV6_PROTO
        && total_orig > l4_offset
        && packet[l4_offset] < 128
    {
        return None;
    }

    let quote_len = packet.len().min(IPV6_MIN_PMTU_QUOTE);
    let icmp_len = 8 + quote_len;
    let total_len = 40 + icmp_len;
    let mut buf = TX_POOL.take(total_len);
    write_ipv6_header(
        &mut buf[..40],
        source.octets(),
        orig_src.octets(),
        ICMPV6_PROTO,
        icmp_len,
    );
    buf[40] = 2; // Packet Too Big
    buf[41] = 0;
    buf[42..44].copy_from_slice(&[0, 0]);
    buf[44..48].copy_from_slice(&mtu.to_be_bytes());
    buf[48..total_len].copy_from_slice(&packet[..quote_len]);
    let pseudo = partial_sum(&source.octets())
        + partial_sum(&src_bytes)
        + (icmp_len as u32)
        + u32::from(ICMPV6_PROTO);
    let sum = checksum(&buf[40..total_len], pseudo);
    buf[42..44].copy_from_slice(&sum.to_be_bytes());
    Some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_v4_echo(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let icmp_len = 8 + payload.len();
        let mut pkt = vec![0u8; 20 + icmp_len];
        write_ipv4_header(&mut pkt[..20], src, dst, ICMPV4_PROTO, icmp_len);
        pkt[20] = 8; // Echo Request
        pkt[21] = 0;
        pkt[24..26].copy_from_slice(&0x1234u16.to_be_bytes());
        pkt[26..28].copy_from_slice(&0x0001u16.to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        let sum = checksum(&pkt[20..], 0);
        pkt[22..24].copy_from_slice(&sum.to_be_bytes());
        pkt
    }

    fn build_v6_echo(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
        let icmp_len = 8 + payload.len();
        let mut pkt = vec![0u8; 40 + icmp_len];
        write_ipv6_header(
            &mut pkt[..40],
            src.octets(),
            dst.octets(),
            ICMPV6_PROTO,
            icmp_len,
        );
        pkt[40] = 128; // Echo Request
        pkt[41] = 0;
        pkt[44..46].copy_from_slice(&0xabcdu16.to_be_bytes());
        pkt[46..48].copy_from_slice(&0x0002u16.to_be_bytes());
        pkt[48..].copy_from_slice(payload);
        let pseudo = partial_sum(&src.octets())
            + partial_sum(&dst.octets())
            + (icmp_len as u32)
            + u32::from(ICMPV6_PROTO);
        let sum = checksum(&pkt[40..], pseudo);
        pkt[42..44].copy_from_slice(&sum.to_be_bytes());
        pkt
    }

    #[test]
    fn ipv4_echo_request_replies_in_place_with_valid_checksums() {
        let mut pkt = build_v4_echo([198, 18, 0, 2], [1, 1, 1, 1], b"hello-ping");
        pkt[8] = 37; // non-default TTL
        let ip_sum = checksum(&pkt[..20], 0);
        // Recompute header checksum after changing TTL in test setup.
        let old_sum = u16::from_be_bytes([pkt[10], pkt[11]]);
        let mut upd = ChecksumUpdater::new(old_sum);
        upd.sub_u16(u16::from_be_bytes([64, ICMPV4_PROTO]));
        upd.add_u16(u16::from_be_bytes([37, ICMPV4_PROTO]));
        pkt[10..12].copy_from_slice(&upd.finish().to_be_bytes());
        assert_ne!(ip_sum, 0);

        assert!(try_handle_echo_reply(&mut pkt));
        assert_eq!(&pkt[12..16], &[1, 1, 1, 1]);
        assert_eq!(&pkt[16..20], &[198, 18, 0, 2]);
        assert_eq!(pkt[8], 64);
        assert_eq!(pkt[20], 0); // Echo Reply
        assert_eq!(&pkt[28..], b"hello-ping");
        assert!(Ipv4Packet::new_checked(&pkt).unwrap().verify_checksum());
        assert_eq!(checksum(&pkt[20..], 0), 0);
    }

    #[test]
    fn ipv6_echo_request_with_ext_header_replies_with_valid_checksum() {
        let src: Ipv6Addr = "fdfe:dcba:9876::2".parse().unwrap();
        let dst: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();
        let icmp_len = 8 + 4;
        // 40B IPv6 + 8B Hop-by-Hop + 12B ICMPv6 Echo Request
        let mut pkt = vec![0u8; 40 + 8 + icmp_len];
        write_ipv6_header(&mut pkt[..40], src.octets(), dst.octets(), 0, 8 + icmp_len);
        pkt[40] = ICMPV6_PROTO; // next header in Hop-by-Hop
        pkt[41] = 0; // 8 bytes
        pkt[48] = 128;
        pkt[52..56].copy_from_slice(&0x11223344u32.to_be_bytes());
        pkt[56..60].copy_from_slice(b"pong");
        let pseudo = partial_sum(&src.octets())
            + partial_sum(&dst.octets())
            + (icmp_len as u32)
            + u32::from(ICMPV6_PROTO);
        let sum = checksum(&pkt[48..], pseudo);
        pkt[50..52].copy_from_slice(&sum.to_be_bytes());

        assert!(try_handle_echo_reply(&mut pkt));
        assert_eq!(pkt.len(), 40 + icmp_len);
        assert_eq!(pkt[6], ICMPV6_PROTO);
        assert_eq!(&pkt[8..24], &dst.octets());
        assert_eq!(&pkt[24..40], &src.octets());
        assert_eq!(pkt[40], 129);
        assert_eq!(&pkt[48..], b"pong");
        let reply_pseudo = partial_sum(&dst.octets())
            + partial_sum(&src.octets())
            + (icmp_len as u32)
            + u32::from(ICMPV6_PROTO);
        assert_eq!(checksum(&pkt[40..], reply_pseudo), 0);
    }

    #[test]
    fn invalid_checksum_or_multicast_echo_is_ignored() {
        let mut bad = build_v4_echo([198, 18, 0, 2], [1, 1, 1, 1], b"abc");
        bad[22] ^= 0xff;
        let orig = bad.clone();
        assert!(!try_handle_echo_reply(&mut bad));
        assert_eq!(bad, orig);

        let mut mcast = build_v6_echo(
            "fdfe:dcba:9876::2".parse().unwrap(),
            "ff02::1".parse().unwrap(),
            b"abc",
        );
        assert!(!try_handle_echo_reply(&mut mcast));
    }

    #[test]
    fn build_packet_too_big_v4_and_v6_and_storm_guard() {
        // Large IPv4 UDP packet (> 576B)
        let mut big_v4 = vec![0u8; 1400];
        write_ipv4_header(&mut big_v4[..20], [198, 18, 0, 2], [8, 8, 8, 8], 17, 1380);
        let ptb4 = build_packet_too_big(&big_v4, IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), 1280)
            .expect("should build IPv4 PTB");
        assert_eq!(ptb4.len(), 576);
        assert_eq!(ptb4[9], ICMPV4_PROTO);
        assert_eq!(ptb4[20], 3);
        assert_eq!(ptb4[21], 4);
        assert_eq!(u16::from_be_bytes([ptb4[26], ptb4[27]]), 1280);
        assert!(Ipv4Packet::new_checked(&ptb4).unwrap().verify_checksum());
        assert_eq!(checksum(&ptb4[20..], 0), 0);
        // Must not generate ICMP error in response to ICMP error.
        assert!(
            build_packet_too_big(&ptb4, IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), 1280).is_none()
        );

        // Large IPv6 UDP packet (> 1280B)
        let src6: Ipv6Addr = "fdfe:dcba:9876::2".parse().unwrap();
        let dst6: Ipv6Addr = "2001:4860:4860::8888".parse().unwrap();
        let mut big_v6 = vec![0u8; 1500];
        write_ipv6_header(&mut big_v6[..40], src6.octets(), dst6.octets(), 17, 1460);
        let router6: Ipv6Addr = "fdfe:dcba:9876::1".parse().unwrap();
        let ptb6 = build_packet_too_big(&big_v6, IpAddr::V6(router6), 1280)
            .expect("should build IPv6 PTB");
        assert_eq!(ptb6.len(), 1280);
        assert_eq!(ptb6[6], ICMPV6_PROTO);
        assert_eq!(ptb6[40], 2);
        assert_eq!(ptb6[41], 0);
        assert_eq!(
            u32::from_be_bytes([ptb6[44], ptb6[45], ptb6[46], ptb6[47]]),
            1280
        );
        let pseudo = partial_sum(&router6.octets())
            + partial_sum(&src6.octets())
            + ((ptb6.len() - 40) as u32)
            + u32::from(ICMPV6_PROTO);
        assert_eq!(checksum(&ptb6[40..], pseudo), 0);
        // Must not generate ICMPv6 error in response to ICMPv6 error.
        assert!(build_packet_too_big(&ptb6, IpAddr::V6(router6), 1280).is_none());
    }
}
