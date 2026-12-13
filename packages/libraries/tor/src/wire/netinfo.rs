//! Read-only NETINFO inspection for link versions 4 and 5.
//! https://spec.torproject.org/tor-spec/negotiating-channels.html#netinfo-cells
#![forbid(unsafe_code)]

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::CELL_BODY_LEN;

const NETINFO: u8 = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Frame,
    Record,
}

/// Untrusted fields reported by the sender. These do not establish time,
/// identity or a peer's reachability.
pub struct UnverifiedNetinfo<'a> {
    /// The sender's raw seconds field. A client can report zero.
    pub timestamp: u32,
    /// The sender's description of the other endpoint, when recognized.
    pub other_address: Option<IpAddr>,
    my_addresses: &'a [u8],
}

/// Inspect one complete fixed-width NETINFO cell after link negotiation.
/// Unsupported address types and mismatched address sizes are skipped if
/// their declared bytes fit. Bytes after the declared records are padding.
pub fn inspect(cell: &[u8]) -> Result<UnverifiedNetinfo<'_>, Error> {
    let [0, 0, 0, 0, NETINFO, body @ ..] = cell else {
        return Err(Error::Frame);
    };
    if body.len() != CELL_BODY_LEN {
        return Err(Error::Frame);
    }

    let [a, b, c, d, rest @ ..] = body else {
        return Err(Error::Record);
    };
    let timestamp = u32::from_be_bytes([*a, *b, *c, *d]);
    let (other_address, rest) = read_address(rest)?;
    let (&count, addresses) = rest.split_first().ok_or(Error::Record)?;
    let mut remaining = addresses;
    for _ in 0..count {
        let (_, tail) = read_address(remaining)?;
        remaining = tail;
    }
    let my_addresses = &addresses[..addresses.len() - remaining.len()];
    Ok(UnverifiedNetinfo {
        timestamp,
        other_address,
        my_addresses,
    })
}

impl UnverifiedNetinfo<'_> {
    /// Iterate over recognized addresses the sender reports for itself, in
    /// wire order. Only the validated, declared records are visited.
    pub fn my_addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        let mut rest = self.my_addresses;
        core::iter::from_fn(move || {
            while !rest.is_empty() {
                let (address, remaining) = read_address(rest).ok()?;
                rest = remaining;
                if address.is_some() {
                    return address;
                }
            }
            None
        })
    }
}

fn read_address(input: &[u8]) -> Result<(Option<IpAddr>, &[u8]), Error> {
    let [kind, len, rest @ ..] = input else {
        return Err(Error::Record);
    };
    let (value, remaining) = rest
        .split_at_checked(usize::from(*len))
        .ok_or(Error::Record)?;
    let address = match (*kind, value) {
        (4, &[a, b, c, d]) => Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d))),
        (6, value) => <[u8; 16]>::try_from(value)
            .ok()
            .map(|octets| IpAddr::V6(Ipv6Addr::from(octets))),
        _ => None,
    };
    Ok((address, remaining))
}

#[cfg(test)]
mod tests {
    use super::*;

    const IPV6: [u8; 16] = [
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9,
    ];

    fn fixed_cell(body: &[u8]) -> [u8; 514] {
        let mut cell = [0; 514];
        cell[4] = 8;
        cell[5..5 + body.len()].copy_from_slice(body);
        cell
    }

    #[test]
    fn reads_network_order_time_and_both_address_families() {
        let mut cell = fixed_cell(&[1, 2, 3, 4, 4, 4, 192, 0, 2, 10, 2, 6, 16]);
        cell[18..34].copy_from_slice(&IPV6);
        cell[34..40].copy_from_slice(&[4, 4, 198, 51, 100, 20]);
        // A valid-looking record in padding is outside the count.
        cell[40..46].copy_from_slice(&[4, 4, 203, 0, 113, 30]);
        let parsed = inspect(&cell).unwrap();
        assert_eq!(parsed.timestamp, 0x0102_0304);
        assert_eq!(parsed.other_address, Some("192.0.2.10".parse().unwrap()));
        assert!(parsed.my_addresses().eq([
            "2001:db8::9".parse::<IpAddr>().unwrap(),
            "198.51.100.20".parse::<IpAddr>().unwrap(),
        ]));
    }

    #[test]
    fn reads_ipv6_as_other_address_with_no_sender_addresses() {
        let mut cell = fixed_cell(&[0, 0, 0, 0, 6, 16]);
        cell[11..27].copy_from_slice(&IPV6);
        let parsed = inspect(&cell).unwrap();
        assert_eq!(parsed.timestamp, 0);
        assert_eq!(parsed.other_address, Some("2001:db8::9".parse().unwrap()));
        assert_eq!(parsed.my_addresses().next(), None);
    }

    #[test]
    fn skips_complete_unknown_records_and_wrong_sizes() {
        let cell = fixed_cell(&[
            0, 0, 0, 0, 0x7f, 1, 0, 4, 4, 2, 192, 0, 0x7f, 0, 6, 1, 0, 4, 4,
            203, 0, 113, 8,
        ]);
        let parsed = inspect(&cell).unwrap();
        assert_eq!(parsed.other_address, None);
        assert!(
            parsed
                .my_addresses()
                .eq(["203.0.113.8".parse::<IpAddr>().unwrap()])
        );

        let cell = fixed_cell(&[0, 0, 0, 0, 6, 1, 0, 0]);
        assert_eq!(inspect(&cell).unwrap().other_address, None);
    }

    #[test]
    fn requires_exact_wide_frame_with_zero_circuit_id() {
        let mut cell = fixed_cell(&[0, 0, 0, 0, 4, 4, 192, 0, 2, 1, 0]);
        assert!(matches!(inspect(&cell[..512]), Err(Error::Frame)));
        assert!(matches!(inspect(&cell[..513]), Err(Error::Frame)));
        let mut extended = [0; 515];
        extended[..514].copy_from_slice(&cell);
        assert!(matches!(inspect(&extended), Err(Error::Frame)));
        cell[3] = 1;
        assert!(matches!(inspect(&cell), Err(Error::Frame)));
        cell[3] = 0;
        cell[4] = 7;
        assert!(matches!(inspect(&cell), Err(Error::Frame)));
    }

    #[test]
    fn declared_records_must_fit_even_when_their_type_is_ignored() {
        // The 502 remaining bytes fit 251 empty address records.
        let mut cell = fixed_cell(&[0, 0, 0, 0, 0x7f, 0, 251]);
        assert_eq!(inspect(&cell).unwrap().my_addresses().next(), None);
        // The same count leaves no room for a final address payload.
        cell[513] = 1;
        assert!(matches!(inspect(&cell), Err(Error::Record)));
        cell[513] = 0;
        cell[11] = 252;
        assert!(matches!(inspect(&cell), Err(Error::Record)));
    }
}
