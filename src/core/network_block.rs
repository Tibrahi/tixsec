use crate::core::error::{Error, Result};
use crate::core::events::{EventInput, EventStore};
use crate::core::storage::StatePaths;
use crate::core::store::{read_integrity_store, write_integrity_store};
use std::net::IpAddr;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

pub const BLOCKS_FORMAT: &str = "tixsec-network-blocks-v1";
const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;
const AF_NETLINK: i32 = 16;
const SOCK_RAW: i32 = 3;
const NETLINK_ROUTE: i32 = 0;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const RTN_BLACKHOLE: u8 = 6;
const RT_TABLE_MAIN: u8 = 254;
const RTPROT_STATIC: u8 = 4;
const RTA_DST: u16 = 1;
const NLMSG_HEADER_LEN: usize = 16;
const RTMSG_LEN: usize = 12;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteBlock {
    pub ip: String,
    pub family: String,
    pub created_unix: u64,
    pub verified: bool,
}

pub fn blocks_path(paths: &StatePaths) -> PathBuf {
    paths.root.join("network/blocks.log")
}

fn parse_ip(value: &str) -> Result<IpAddr> {
    value
        .trim()
        .parse::<IpAddr>()
        .map_err(|_| Error::invalid_argument("network block target must be a valid IP address"))
}

fn family_for(ip: IpAddr) -> (i32, u8, Vec<u8>) {
    match ip {
        IpAddr::V4(address) => (AF_INET, 32, address.octets().to_vec()),
        IpAddr::V6(address) => (AF_INET6, 128, address.octets().to_vec()),
    }
}

fn push_attr(buffer: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
    let length = 4 + payload.len();
    buffer.extend_from_slice(&(length as u16).to_le_bytes());
    buffer.extend_from_slice(&attr_type.to_le_bytes());
    buffer.extend_from_slice(payload);
    while buffer.len() % 4 != 0 {
        buffer.push(0);
    }
}

pub fn encode_route_request(ip: IpAddr, add: bool) -> Vec<u8> {
    let (family, prefix_len, octets) = family_for(ip);
    let route_type = if add { RTN_BLACKHOLE } else { 0 };
    let mut body = Vec::new();
    body.push(family as u8);
    body.push(prefix_len);
    body.push(0);
    body.push(0);
    body.push(RT_TABLE_MAIN);
    body.push(RTPROT_STATIC);
    body.push(0);
    body.push(route_type);
    body.extend_from_slice(&0u32.to_le_bytes());
    push_attr(&mut body, RTA_DST, &octets);
    let total_len = NLMSG_HEADER_LEN + body.len();
    let mut message = Vec::with_capacity(total_len);
    message.extend_from_slice(&(total_len as u32).to_le_bytes());
    message.extend_from_slice(&(if add { RTM_NEWROUTE } else { RTM_DELROUTE }).to_le_bytes());
    let flags = if add {
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
    } else {
        NLM_F_REQUEST | NLM_F_ACK
    };
    message.extend_from_slice(&flags.to_le_bytes());
    message.extend_from_slice(&1u32.to_le_bytes());
    message.extend_from_slice(&0u32.to_le_bytes());
    message.extend_from_slice(&body);
    message
}

pub fn encode_route_query(ip: IpAddr) -> Vec<u8> {
    let (family, prefix_len, octets) = family_for(ip);
    let mut body = Vec::new();
    body.push(family as u8);
    body.push(prefix_len);
    body.push(0);
    body.push(0);
    body.push(RT_TABLE_MAIN);
    body.push(RTPROT_STATIC);
    body.push(0);
    body.push(0);
    body.extend_from_slice(&0u32.to_le_bytes());
    push_attr(&mut body, RTA_DST, &octets);
    let total_len = NLMSG_HEADER_LEN + body.len();
    let mut message = Vec::with_capacity(total_len);
    message.extend_from_slice(&(total_len as u32).to_le_bytes());
    message.extend_from_slice(&RTM_GETROUTE.to_le_bytes());
    message.extend_from_slice(&(NLM_F_REQUEST).to_le_bytes());
    message.extend_from_slice(&2u32.to_le_bytes());
    message.extend_from_slice(&0u32.to_le_bytes());
    message.extend_from_slice(&body);
    message
}

pub fn encode_route_dump_request(ip: IpAddr) -> Vec<u8> {
    let (family, _, _) = family_for(ip);
    let mut body = Vec::new();
    body.push(family as u8);
    body.push(0);
    body.push(0);
    body.push(0);
    body.push(0);
    body.push(0);
    body.push(0);
    body.push(0);
    body.extend_from_slice(&0u32.to_le_bytes());
    let total_len = NLMSG_HEADER_LEN + body.len();
    let mut message = Vec::with_capacity(total_len);
    message.extend_from_slice(&(total_len as u32).to_le_bytes());
    message.extend_from_slice(&RTM_GETROUTE.to_le_bytes());
    message.extend_from_slice(&(NLM_F_REQUEST | 0x300).to_le_bytes());
    message.extend_from_slice(&3u32.to_le_bytes());
    message.extend_from_slice(&0u32.to_le_bytes());
    message.extend_from_slice(&body);
    message
}

fn route_attr_ipv4(body: &[u8]) -> Option<[u8; 4]> {
    let mut offset = RTMSG_LEN;
    while offset + 4 <= body.len() {
        let length = u16::from_le_bytes([body[offset], body[offset + 1]]) as usize;
        let attr_type = u16::from_le_bytes([body[offset + 2], body[offset + 3]]);
        if length < 4 || offset + length > body.len() {
            break;
        }
        if attr_type == RTA_DST && length >= 8 {
            return Some([
                body[offset + 4],
                body[offset + 5],
                body[offset + 6],
                body[offset + 7],
            ]);
        }
        offset += (length + 3) & !3;
    }
    None
}

fn route_attr_ipv6(body: &[u8]) -> Option<[u8; 16]> {
    let mut offset = RTMSG_LEN;
    while offset + 4 <= body.len() {
        let length = u16::from_le_bytes([body[offset], body[offset + 1]]) as usize;
        let attr_type = u16::from_le_bytes([body[offset + 2], body[offset + 3]]);
        if length < 4 || offset + length > body.len() {
            break;
        }
        if attr_type == RTA_DST && length >= 20 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&body[offset + 4..offset + 20]);
            return Some(octets);
        }
        offset += (length + 3) & !3;
    }
    None
}

pub fn parse_route_dump_message(buffer: &[u8], target: IpAddr) -> Result<(bool, bool)> {
    let mut offset = 0usize;
    let mut found = false;
    let mut done = false;
    while offset + NLMSG_HEADER_LEN <= buffer.len() {
        let length = u32::from_le_bytes(
            buffer[offset..offset + 4]
                .try_into()
                .map_err(|_| Error::lifecycle("netlink dump length is invalid"))?,
        ) as usize;
        if length < NLMSG_HEADER_LEN || offset + length > buffer.len() {
            break;
        }
        let message_type = u16::from_le_bytes([buffer[offset + 4], buffer[offset + 5]]);
        let body = &buffer[offset + NLMSG_HEADER_LEN..offset + length];
        match message_type {
            3 => {
                done = true;
                break;
            }
            NLMSG_ERROR => {
                if body.len() >= 4 {
                    let code = i32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                    if code != 0 {
                        return Err(Error::lifecycle(format!(
                            "netlink route dump failed with error {}",
                            -code
                        )));
                    }
                }
            }
            RTM_NEWROUTE if body.len() >= RTMSG_LEN => {
                let route_type = body[7];
                let matches = match target {
                    IpAddr::V4(address) => {
                        route_attr_ipv4(body).map(|octets| octets == address.octets())
                    }
                    IpAddr::V6(address) => {
                        route_attr_ipv6(body).map(|octets| octets == address.octets())
                    }
                };
                if route_type == RTN_BLACKHOLE && matches == Some(true) {
                    found = true;
                }
            }
            _ => {}
        }
        offset += (length + 3) & !3;
    }
    Ok((done, found))
}

pub fn parse_route_reply_blackhole(buffer: &[u8]) -> Result<bool> {
    if buffer.len() < NLMSG_HEADER_LEN {
        return Err(Error::lifecycle("netlink route reply is truncated"));
    }
    let message_type = u16::from_le_bytes([buffer[4], buffer[5]]);
    if message_type == NLMSG_ERROR {
        if buffer.len() < NLMSG_HEADER_LEN + 4 {
            return Err(Error::lifecycle("netlink route error is truncated"));
        }
        let code = i32::from_le_bytes([
            buffer[NLMSG_HEADER_LEN],
            buffer[NLMSG_HEADER_LEN + 1],
            buffer[NLMSG_HEADER_LEN + 2],
            buffer[NLMSG_HEADER_LEN + 3],
        ]);
        if code != 0 {
            return Err(Error::lifecycle(format!(
                "netlink route request failed with error {}",
                -code
            )));
        }
        return Ok(false);
    }
    if message_type == RTM_NEWROUTE && buffer.len() >= NLMSG_HEADER_LEN + RTMSG_LEN {
        let route_type = buffer[NLMSG_HEADER_LEN + 7];
        return Ok(route_type == RTN_BLACKHOLE);
    }
    Ok(false)
}

fn netlink_exchange(request: &[u8]) -> Result<Vec<u8>> {
    let fd = unsafe { libc_socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE) };
    if fd < 0 {
        return Err(Error::lifecycle(
            "failed to open a native netlink route socket",
        ));
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut_request = request.to_vec();
    let sent = unsafe {
        libc_sendto(
            owned.as_raw_fd(),
            mut_request.as_ptr() as *const u8,
            mut_request.len(),
            0,
            std::ptr::null(),
            0,
        )
    };
    if sent < 0 {
        return Err(Error::lifecycle(
            "netlink route request failed (administrator permission is required)",
        ));
    }
    let mut response = [0u8; 4096];
    let received =
        unsafe { libc_recv(owned.as_raw_fd(), response.as_mut_ptr(), response.len(), 0) };
    if received < 0 {
        return Err(Error::lifecycle("netlink route reply could not be read"));
    }
    Ok(response[..received as usize].to_vec())
}

extern "C" {
    #[link_name = "socket"]
    fn libc_socket(domain: i32, socket_type: i32, protocol: i32) -> i32;
    #[link_name = "sendto"]
    fn libc_sendto(
        socket: i32,
        buffer: *const u8,
        length: usize,
        flags: i32,
        address: *const u8,
        address_length: u32,
    ) -> isize;
    #[link_name = "recv"]
    fn libc_recv(socket: i32, buffer: *mut u8, length: usize, flags: i32) -> isize;
}

fn netlink_dump_has_blackhole(ip: IpAddr) -> Result<bool> {
    let fd = unsafe { libc_socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE) };
    if fd < 0 {
        return Err(Error::lifecycle(
            "failed to open a native netlink route socket",
        ));
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let request = encode_route_dump_request(ip);
    let mut request_copy = request.clone();
    let sent = unsafe {
        libc_sendto(
            owned.as_raw_fd(),
            request_copy.as_mut_ptr(),
            request_copy.len(),
            0,
            std::ptr::null(),
            0,
        )
    };
    if sent < 0 {
        return Err(Error::lifecycle(
            "netlink route dump request failed (administrator permission is required)",
        ));
    }
    let mut found = false;
    for _ in 0..64 {
        let mut response = vec![0u8; 65_536];
        let received =
            unsafe { libc_recv(owned.as_raw_fd(), response.as_mut_ptr(), response.len(), 0) };
        if received <= 0 {
            break;
        }
        let (done, message_found) = parse_route_dump_message(&response[..received as usize], ip)?;
        if message_found {
            found = true;
        }
        if done {
            break;
        }
    }
    Ok(found)
}

fn apply_route_block(ip: IpAddr) -> Result<()> {
    let request = encode_route_request(ip, true);
    let reply = netlink_exchange(&request)?;
    let _ = parse_route_reply_blackhole(&reply)?;
    if !netlink_dump_has_blackhole(ip)? {
        let _ = netlink_exchange(&encode_route_request(ip, false));
        return Err(Error::lifecycle(
            "network block was not verified after it was requested",
        ));
    }
    Ok(())
}

fn remove_route_block(ip: IpAddr) -> Result<()> {
    let request = encode_route_request(ip, false);
    let reply = netlink_exchange(&request)?;
    let _ = parse_route_reply_blackhole(&reply)?;
    if netlink_dump_has_blackhole(ip)? {
        return Err(Error::lifecycle("network block removal was not verified"));
    }
    Ok(())
}

pub fn load_blocks(paths: &StatePaths) -> Result<Vec<RouteBlock>> {
    read_integrity_store(&blocks_path(paths), BLOCKS_FORMAT)?
        .iter()
        .map(|fields| {
            if fields.len() != 4 {
                return Err(Error::storage(
                    "network block record has an invalid field count",
                ));
            }
            Ok(RouteBlock {
                ip: fields[0].clone(),
                family: fields[1].clone(),
                created_unix: fields[2]
                    .parse::<u64>()
                    .map_err(|_| Error::storage("network block timestamp is invalid"))?,
                verified: fields[3] == "true",
            })
        })
        .collect()
}

fn save_blocks(paths: &StatePaths, blocks: &[RouteBlock]) -> Result<()> {
    let rows = blocks
        .iter()
        .map(|block| {
            vec![
                block.ip.clone(),
                block.family.clone(),
                block.created_unix.to_string(),
                block.verified.to_string(),
            ]
        })
        .collect::<Vec<_>>();
    write_integrity_store(&blocks_path(paths), BLOCKS_FORMAT, &rows)
}

fn append_enforcement_event(
    paths: &StatePaths,
    operation: &str,
    ip: &str,
    detail: &str,
    now: u64,
) -> Result<()> {
    let mut store = EventStore::open(&paths.events)?;
    store.append(EventInput {
        category: "enforcement".to_owned(),
        source: "tixsec:network-response".to_owned(),
        observed_unix: now,
        collected_unix: now,
        quality: "verified_native_route_block".to_owned(),
        actor: "operator".to_owned(),
        process: "tixsec".to_owned(),
        resource: ip.to_owned(),
        operation: operation.to_owned(),
        result: "verified".to_owned(),
        original: format!("ip={ip}; enforcement=true; detail={detail}"),
    })?;
    Ok(())
}

pub fn block_ip(paths: &StatePaths, value: &str) -> Result<RouteBlock> {
    let ip = parse_ip(value)?;
    let now = unix_now()?;
    apply_route_block(ip)?;
    let mut blocks = load_blocks(paths)?;
    let family = if ip.is_ipv4() { "ipv4" } else { "ipv6" };
    blocks.retain(|block| block.ip != ip.to_string());
    let record = RouteBlock {
        ip: ip.to_string(),
        family: family.to_owned(),
        created_unix: now,
        verified: true,
    };
    blocks.push(record.clone());
    save_blocks(paths, &blocks)?;
    append_enforcement_event(
        paths,
        "network_block_applied",
        &record.ip,
        "blackhole route applied and verified",
        now,
    )?;
    Ok(record)
}

pub fn unblock_ip(paths: &StatePaths, value: &str) -> Result<String> {
    let ip = parse_ip(value)?;
    let now = unix_now()?;
    remove_route_block(ip)?;
    let mut blocks = load_blocks(paths)?;
    blocks.retain(|block| block.ip != ip.to_string());
    save_blocks(paths, &blocks)?;
    append_enforcement_event(
        paths,
        "network_block_removed",
        &ip.to_string(),
        "blackhole route removed",
        now,
    )?;
    Ok(ip.to_string())
}

fn unix_now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| Error::lifecycle("system clock is before the Unix epoch"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn route_block_request_encodes_blackhole_route() {
        let request = encode_route_request("203.0.113.7".parse::<Ipv4Addr>().unwrap().into(), true);
        assert_eq!(u16::from_le_bytes([request[4], request[5]]), RTM_NEWROUTE);
        assert_eq!(request[NLMSG_HEADER_LEN], AF_INET as u8);
        assert_eq!(request[NLMSG_HEADER_LEN + 1], 32);
        assert_eq!(request[NLMSG_HEADER_LEN + 7], RTN_BLACKHOLE);
        let flags = u16::from_le_bytes([request[6], request[7]]);
        assert!(flags & NLM_F_CREATE != 0);
    }

    #[test]
    fn route_reply_parses_blackhole_type() {
        let mut reply = vec![0u8; NLMSG_HEADER_LEN + RTMSG_LEN];
        reply[4..6].copy_from_slice(&RTM_NEWROUTE.to_le_bytes());
        reply[NLMSG_HEADER_LEN + 7] = RTN_BLACKHOLE;
        assert!(parse_route_reply_blackhole(&reply).unwrap());
        let mut error = vec![0u8; NLMSG_HEADER_LEN + 4];
        error[4..6].copy_from_slice(&NLMSG_ERROR.to_le_bytes());
        error[NLMSG_HEADER_LEN..NLMSG_HEADER_LEN + 4].copy_from_slice(&0i32.to_le_bytes());
        assert!(!parse_route_reply_blackhole(&error).unwrap());
    }

    #[test]
    fn route_dump_parser_finds_blackhole_route() {
        let mut message = vec![0u8; NLMSG_HEADER_LEN + RTMSG_LEN + 8];
        message[0..4].copy_from_slice(&(message.len() as u32).to_le_bytes());
        message[4..6].copy_from_slice(&RTM_NEWROUTE.to_le_bytes());
        message[NLMSG_HEADER_LEN + 7] = RTN_BLACKHOLE;
        let attr_offset = NLMSG_HEADER_LEN + RTMSG_LEN;
        message[attr_offset..attr_offset + 2].copy_from_slice(&8u16.to_le_bytes());
        message[attr_offset + 2..attr_offset + 4].copy_from_slice(&RTA_DST.to_le_bytes());
        message[attr_offset + 4..attr_offset + 8].copy_from_slice(&[203, 0, 113, 7]);
        let target: IpAddr = "203.0.113.7".parse().unwrap();
        let (done, found) = parse_route_dump_message(&message, target).unwrap();
        assert!(!done);
        assert!(found);
        let other: IpAddr = "203.0.113.8".parse().unwrap();
        assert!(!parse_route_dump_message(&message, other).unwrap().1);
    }

    #[test]
    fn invalid_ip_is_rejected() {
        let paths = crate::core::storage::from_explicit_root(std::env::temp_dir().join("x"));
        assert!(block_ip(&paths, "not-an-ip").is_err());
    }
}
