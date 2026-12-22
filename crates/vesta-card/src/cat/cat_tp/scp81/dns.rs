//! GP Amendment B §3.10.4 uses classic UDP DNS (RFC 1035), first AAAA, then A.
use super::{merge_fields, push, wire, Result, Retry, Sw};
use alloc::{collections::VecDeque, vec, vec::Vec};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const IN: u16 = 1;
pub(super) const AAAA: u16 = 28;
pub(super) const A: u16 = 1;
pub(super) const MAX_DATAGRAM: usize = 512;

pub(super) fn query(id: u16, name: &[u8], kind: u16) -> Vec<u8> {
    let mut message = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    message[..2].copy_from_slice(&id.to_be_bytes());
    message.extend_from_slice(name);
    message.extend(kind.to_be_bytes());
    message.extend(IN.to_be_bytes());
    message
}

fn take<'a>(msg: &'a [u8], offset: &mut usize, len: usize) -> Result<&'a [u8]> {
    let bytes = msg.get(*offset..*offset + len).ok_or(Sw::DATA)?;
    *offset += len;
    Ok(bytes)
}

fn word(msg: &[u8], offset: &mut usize) -> Result<u16> {
    let bytes = take(msg, offset, 2)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn name(msg: &[u8], offset: &mut usize) -> Result<Vec<u8>> {
    let mut cursor = *offset;
    let mut end = None;
    let mut ceiling = cursor;
    let mut labels = Vec::new();
    loop {
        let width = take(msg, &mut cursor, 1)?[0];
        match width {
            0 => {
                labels.push(0);
                *offset = end.unwrap_or(cursor);
                return Ok(labels);
            }
            1..=63 => {
                if labels.len() + 1 + usize::from(width) >= 255 {
                    return Err(Sw::DATA);
                }
                labels.push(width);
                labels.extend(take(msg, &mut cursor, usize::from(width))?);
            }
            0xc0..=0xff => {
                let low = take(msg, &mut cursor, 1)?[0];
                let target = usize::from(u16::from_be_bytes([width & 63, low]));
                // Pointers refer to an earlier occurrence. A descending bound
                // also guarantees termination for chains of pointers.
                if target < 12 || target >= ceiling {
                    return Err(Sw::DATA);
                }
                end.get_or_insert(cursor);
                ceiling = target;
                cursor = target;
            }
            _ => return Err(Sw::DATA),
        }
    }
}

pub(super) fn addresses(msg: &[u8], id: u16, host: &[u8], kind: u16) -> Result<Vec<IpAddr>> {
    let mut cursor = 0;
    if msg.len() > MAX_DATAGRAM || word(msg, &mut cursor)? != id {
        return Err(Sw::DATA);
    }
    let flags = word(msg, &mut cursor)?;
    if flags & 0xfa4f != 0x8000 || word(msg, &mut cursor)? != 1 {
        return Err(Sw::DATA);
    }
    let answers = word(msg, &mut cursor)?;
    let authority = word(msg, &mut cursor)?;
    let additional = word(msg, &mut cursor)?;
    if !name(msg, &mut cursor)?.eq_ignore_ascii_case(host)
        || word(msg, &mut cursor)? != kind
        || word(msg, &mut cursor)? != IN
    {
        return Err(Sw::DATA);
    }
    let mut aliases = Vec::new();
    let mut records = Vec::new();
    for index in 0..u32::from(answers) + u32::from(authority) + u32::from(additional) {
        let owner = name(msg, &mut cursor)?;
        let rrtype = word(msg, &mut cursor)?;
        let class = word(msg, &mut cursor)?;
        take(msg, &mut cursor, 4)?; // TTL, no cache
        let size = usize::from(word(msg, &mut cursor)?);
        let mut rdata = cursor;
        let value = take(msg, &mut cursor, size)?;
        if index >= u32::from(answers) || class != IN {
            continue;
        }
        if rrtype == 5 {
            let target = name(msg, &mut rdata)?;
            if rdata != cursor {
                return Err(Sw::DATA);
            }
            aliases.push((owner, target));
        } else if rrtype == kind {
            let addr = match kind {
                A => IpAddr::V4(Ipv4Addr::from(
                    <[u8; 4]>::try_from(value).map_err(|_| Sw::DATA)?,
                )),
                AAAA => IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(value).map_err(|_| Sw::DATA)?,
                )),
                _ => return Err(Sw::DATA),
            };
            records.push((owner, addr));
        }
    }
    if cursor != msg.len() {
        return Err(Sw::DATA);
    }
    let mut owner = host;
    for _ in 0..=aliases.len() {
        let mut matches = aliases
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(owner));
        let Some((_, target)) = matches.next() else {
            return Ok(records
                .into_iter()
                .filter_map(|(n, addr)| n.eq_ignore_ascii_case(owner).then_some(addr))
                .collect());
        };
        if matches.next().is_some() {
            return Err(Sw::DATA);
        }
        owner = target;
    }
    Err(Sw::DATA)
}

#[derive(Clone, Copy, PartialEq)]
enum Stage {
    Discover,
    Query,
    Ras,
}

pub(super) struct Resolver {
    stage: Stage,
    fqdn: Vec<u8>,
    dns_fields: Vec<u8>,
    ras_fields: Vec<u8>,
    first_server: Option<IpAddr>,
    discover: bool,
    fallback_dns: Vec<IpAddr>,
    fallback_ras: Vec<IpAddr>,
    servers: VecDeque<IpAddr>,
    hosts: VecDeque<IpAddr>,
    resolved: Vec<IpAddr>,
    discover_retry: Retry,
    dns_retry: Retry,
    retries: u16,
    id: u16,
    kind: u16,
    request: Vec<u8>,
    sent: usize,
    received: Vec<u8>,
}

pub(super) fn ip(bytes: &[u8]) -> Result<IpAddr> {
    match bytes {
        [0x21, a, b, c, d] => Ok(Ipv4Addr::new(*a, *b, *c, *d).into()),
        [0x57, octets @ ..] => {
            Ok(Ipv6Addr::from(<[u8; 16]>::try_from(octets).map_err(|_| Sw::DATA)?).into())
        }
        _ => Err(Sw::DATA),
    }
}

fn list(mut data: &[u8]) -> Result<Vec<IpAddr>> {
    let mut addrs = Vec::new();
    while !data.is_empty() {
        let (0x3e | 0xbe, v) = wire::take(&mut data)? else {
            return Err(Sw::DATA);
        };
        addrs.push(ip(v)?);
    }
    Ok(addrs)
}

fn endpoint(fields: &[u8], addr: IpAddr, proto: u8) -> Result<(Vec<u8>, u8)> {
    let mut fields = fields.to_vec();
    let mut value = Vec::new();
    match addr {
        IpAddr::V4(addr) => {
            value.push(0x21);
            value.extend(addr.octets());
        }
        IpAddr::V6(addr) => {
            value.push(0x57);
            value.extend(addr.octets());
        }
    }
    wire::put(&mut fields, 0xbe, &value);
    let (command, size) = push::bip_open_command(&fields, 224, proto)?;
    Ok((command, size as u8))
}

impl Resolver {
    pub(super) fn new(
        ras_fields: Vec<u8>,
        layers: &[&[u8]],
        id: u16,
        me_dns: bool,
    ) -> Result<Self> {
        let mut fqdn = &[][..];
        let mut dns_fields = Vec::new();
        let mut fallback_dns = Vec::new();
        let mut fallback_ras = Vec::new();
        let mut discover_retry = Retry::default();
        let mut dns_retry = Retry::default();
        for &layer in layers {
            let mut raw = layer;
            let mut fields = alloc::collections::BTreeMap::new();
            while !raw.is_empty() {
                let (tag, v) = wire::take(&mut raw)?;
                if fields.insert(tag, v).is_some() || v.is_empty() {
                    return Err(Sw::DATA);
                }
            }
            if let Some(&name) = fields.get(&0xd6) {
                if !name.eq_ignore_ascii_case(fqdn) {
                    fallback_ras.clear();
                }
                fqdn = name;
            }
            for (tag, value) in fields {
                match tag {
                    0xd0 | 0xd6 | 0xf7 | 0xf9 => (), // The optional caches are not maintained.
                    0xd1 => discover_retry = Retry::parse(Some(value))?,
                    0xd2 => dns_retry = Retry::parse(Some(value))?,
                    0xfa => dns_fields.push(value),
                    0xfb => fallback_ras = list(value)?,
                    0xfc => fallback_dns = list(value)?,
                    _ => return Err(Sw::DATA),
                }
            }
        }
        if !vesta_profile::security_domain::valid_dns_name(fqdn) {
            return Err(Sw::DATA);
        }
        let mut fields = merge_fields(&dns_fields)?;
        let first_server = fields
            .remove(&(2, 0x3e))
            .map(|v| {
                let (_, addr) = wire::single(&v)?;
                ip(addr)
            })
            .transpose()?;
        let discover = first_server.is_none() && me_dns;
        let dns_fields = fields.into_values().flatten().collect();
        let mut resolver = Self {
            stage: Stage::Discover,
            fqdn: fqdn.into(),
            dns_fields,
            ras_fields,
            first_server,
            discover,
            fallback_dns,
            fallback_ras,
            servers: VecDeque::new(),
            hosts: VecDeque::new(),
            resolved: Vec::new(),
            discover_retry,
            dns_retry,
            retries: 0,
            id,
            kind: AAAA,
            request: Vec::new(),
            sent: 0,
            received: Vec::new(),
        };
        resolver.restart()?;
        Ok(resolver)
    }

    pub(super) fn retry_order(&self) -> Vec<IpAddr> {
        let first = self
            .hosts
            .front()
            .and_then(|ip| self.resolved.iter().position(|v| v == ip))
            .unwrap_or(0);
        self.resolved[first..]
            .iter()
            .chain(&self.resolved[..first])
            .copied()
            .collect()
    }

    pub(super) fn restore_addresses(&mut self, addresses: &[IpAddr]) -> Result<()> {
        self.resolved = addresses.to_vec();
        self.hosts.clear();
        self.restart()
    }

    pub(super) fn restart(&mut self) -> Result<()> {
        if !self.resolved.is_empty() {
            // Prefer the most recently reached RAS on a resumed HTTP dialog.
            self.hosts = self.retry_order().into();
            self.stage = Stage::Ras;
            return Ok(());
        }
        self.servers.clear();
        self.hosts.clear();
        self.servers.extend(self.first_server);
        self.servers.extend(self.fallback_dns.iter().copied());
        if self.discover {
            self.stage = Stage::Discover;
            self.retries = self.discover_retry.count;
            Ok(())
        } else {
            self.start_server()
        }
    }

    fn start_server(&mut self) -> Result<()> {
        if self.servers.is_empty() {
            self.resolved.clone_from(&self.fallback_ras);
            self.hosts.extend(self.resolved.iter().copied());
            if self.hosts.is_empty() {
                return Err(Sw::CONDITIONS);
            }
            self.stage = Stage::Ras;
        } else {
            self.stage = Stage::Query;
            self.retries = self.dns_retry.count;
            self.query(AAAA);
        }
        Ok(())
    }

    fn query(&mut self, kind: u16) {
        self.id = self.id.wrapping_add(1);
        self.kind = kind;
        self.request = query(self.id, &self.fqdn, kind);
        self.sent = 0;
        self.received.clear();
    }

    pub(super) fn open(&self) -> Result<(Vec<u8>, u8)> {
        match self.stage {
            Stage::Ras => endpoint(&self.ras_fields, *self.hosts.front().ok_or(Sw::DATA)?, 2),
            Stage::Query => endpoint(&self.dns_fields, *self.servers.front().ok_or(Sw::DATA)?, 1),
            Stage::Discover => {
                let mut fields = self.dns_fields.as_slice();
                let mut bearer = Vec::new();
                while !fields.is_empty() {
                    let before = fields;
                    let (tag, _, _) = super::super::take(&mut fields)?.ok_or(Sw::DATA)?;
                    if tag != 0x3c {
                        bearer.extend_from_slice(&before[..before.len() - fields.len()]);
                    }
                }
                let (command, size) = push::bip_open_command(&bearer, 224, 0)?;
                Ok((command, size as u8))
            }
        }
    }

    pub(super) fn discovering(&self) -> bool {
        self.stage == Stage::Discover
    }
    pub(super) fn resolving(&self) -> bool {
        self.stage != Stage::Ras
    }

    pub(super) fn discovered(&mut self, servers: Vec<IpAddr>) -> Result<()> {
        if servers.is_empty() {
            return Err(Sw::DATA);
        }
        for ip in servers.into_iter().rev() {
            self.servers.push_front(ip);
        }
        self.start_server()
    }

    pub(super) fn output(&self) -> &[u8] {
        &self.request[self.sent..]
    }
    pub(super) fn sent(&mut self, n: usize) {
        self.sent += n;
    }

    // true asks the BIP driver to close UDP and open TCP on the selected RAS.
    pub(super) fn receive(&mut self, bytes: &[u8], remaining: u8) -> Result<bool> {
        if !self.output().is_empty() || self.received.len() + bytes.len() > MAX_DATAGRAM {
            return Err(Sw::DATA);
        }
        self.received.extend(bytes);
        if remaining != 0 {
            return Ok(false);
        }
        let addrs = addresses(&self.received, self.id, &self.fqdn, self.kind)?;
        self.hosts.extend(addrs);
        if self.kind == AAAA {
            self.query(A);
            return Ok(false);
        }
        if self.hosts.is_empty() {
            return Err(Sw::DATA);
        }
        for &addr in &self.fallback_ras {
            if !self.hosts.contains(&addr) {
                self.hosts.push_back(addr);
            }
        }
        self.resolved.extend(self.hosts.iter().copied());
        self.stage = Stage::Ras;
        Ok(true)
    }

    pub(super) fn discovery_unsupported(&mut self) {
        self.discover = false;
        self.retries = 0;
    }

    pub(super) fn failed(&mut self) -> Option<u64> {
        if self.stage == Stage::Ras {
            self.hosts.pop_front();
            return (!self.hosts.is_empty()).then_some(0);
        }
        self.hosts.clear();
        if self.retries != 0 {
            self.retries -= 1;
            if self.stage == Stage::Discover {
                return Some(self.discover_retry.delay_ms);
            }
            self.query(AAAA);
            return Some(self.dns_retry.delay_ms);
        }
        if self.stage == Stage::Query {
            self.servers.pop_front();
        }
        self.start_server().ok().map(|_| 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_matches_question_alias_and_answer_owner() {
        let host = b"\x03ras\x03net\0";
        let mut msg = query(391, host, A);
        msg[2] = 0x81;
        msg[7] = 3;
        // The CNAME "service.net." points back to the question's suffix.
        let alias = b"\x07service\xc0\x10";
        msg.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 0, 0, 10]);
        let target = msg.len() as u8;
        msg.extend(alias);
        msg.extend([0xc0, target, 0, 1, 0, 1, 0, 0, 0, 2, 0, 4, 127, 0, 0, 1]);
        msg.extend([0xc0, 16, 0, 1, 0, 1, 0, 0, 0, 3, 0, 4, 127, 0, 0, 2]);
        assert_eq!(
            addresses(&msg, 391, host, A).unwrap(),
            [IpAddr::V4(Ipv4Addr::LOCALHOST)]
        );
        assert!(addresses(&msg, 392, host, A).is_err());
        assert!(addresses(&msg, 391, host, AAAA).is_err());
        assert!(addresses(&msg, 391, b"\x01x\0", A).is_err());
        for len in 0..msg.len() {
            assert!(addresses(&msg[..len], 391, host, A).is_err());
        }
        msg[target as usize] = 0xc0;
        msg[target as usize + 1] = target;
        assert!(addresses(&msg, 391, host, A).is_err());
    }

    #[test]
    fn me_and_dns_retry_counters_precede_ras_fallback() {
        let ras = vec![0x3c, 3, 2, 1, 0xbb];
        let fields = [
            0xd6, 3, 1, b'x', 0, 0xd1, 7, 0, 1, 0x25, 3, 0, 0, 0x10, 0xd2, 7, 0, 1, 0x25, 3, 0, 0,
            0x20, 0xfa, 5, 0x3c, 3, 1, 0, 53, 0xfc, 7, 0xbe, 5, 0x21, 127, 0, 0, 1, 0xfb, 7, 0xbe,
            5, 0x21, 127, 0, 0, 2,
        ];
        let mut resolver = Resolver::new(ras, &[&fields], 20, true).unwrap();
        assert!(resolver.discovering());
        assert_eq!(resolver.failed(), Some(1000));
        assert_eq!(resolver.failed(), Some(0));
        assert_eq!(resolver.output(), query(21, b"\x01x\0", AAAA));
        assert_eq!(resolver.failed(), Some(2000));
        assert_eq!(resolver.output(), query(22, b"\x01x\0", AAAA));
        assert_eq!(resolver.failed(), Some(0));
        assert!(!resolver.resolving());
        assert!(resolver
            .open()
            .unwrap()
            .0
            .ends_with(&[0xbe, 5, 0x21, 127, 0, 0, 2]));
        assert_eq!(resolver.failed(), None);
    }
}
