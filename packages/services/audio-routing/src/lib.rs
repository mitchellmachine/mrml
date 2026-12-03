#![no_std]
//! Trusted controller events populate this bounded directory. Client identity
//! comes from authenticated IPC; neither endpoint nor stream IDs are grants.
pub mod import;
pub mod inventory;
pub mod pcm;
pub mod protocol;
pub mod release;
pub mod startup;
pub mod warning_tone;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Direction {
    Output = 0,
    Input = 1,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub port: u16,
    pub generation: u64,
    pub direction: Direction,
}
impl Endpoint {
    /// Version 1 endpoint record, little endian. Direction selects a single
    /// capability even when one physical connector supports both directions.
    pub fn encode(self) -> [u8; 12] {
        let mut b = [0; 12];
        b[0] = 1;
        b[1] = self.direction as u8;
        b[2..4].copy_from_slice(&self.port.to_le_bytes());
        b[4..].copy_from_slice(&self.generation.to_le_bytes());
        b
    }
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() != 12 || b[0] != 1 {
            return None;
        }
        let direction = match b[1] {
            0 => Direction::Output,
            1 => Direction::Input,
            _ => return None,
        };
        let id = Self {
            port: u16::from_le_bytes(b[2..4].try_into().ok()?),
            generation: u64::from_le_bytes(b[4..].try_into().ok()?),
            direction,
        };
        (id.generation != 0).then_some(id)
    }
}
/// Implemented by the trusted grant receiver. Check the exact client,
/// connection, direction and grant generation on each transfer.
pub trait Grants {
    fn permits(&self, client: u64, endpoint: Endpoint, grant: u64) -> bool;
}
#[derive(Clone, Copy)]
struct Session {
    serial: u64,
    client: u64,
    endpoint: Endpoint,
    grant: u64,
}
pub struct Router<const P: usize, const S: usize> {
    ports: [Option<Endpoint>; P],
    streams: [Option<Session>; S],
    defaults: [Option<Endpoint>; 2],
    serial: u64,
}
impl<const P: usize, const S: usize> Default for Router<P, S> {
    fn default() -> Self {
        Self {
            ports: [None; P],
            streams: [None; S],
            defaults: [None; 2],
            serial: 0,
        }
    }
}
impl<const P: usize, const S: usize> Router<P, S> {
    fn next(&mut self) -> Option<u64> {
        self.serial = self.serial.checked_add(1)?;
        Some(self.serial)
    }
    pub fn enumerate(&self) -> impl Iterator<Item = Endpoint> + '_ {
        self.ports.iter().flatten().copied()
    }
    /// Owner-only event. Port numbers are assigned by the controller registry.
    pub fn attach(&mut self, port: u16, direction: Direction) -> Option<Endpoint> {
        if self
            .enumerate()
            .any(|p| p.port == port && p.direction == direction)
        {
            return None;
        }
        let slot = self.ports.iter().position(Option::is_none)?;
        let endpoint = Endpoint {
            port,
            direction,
            generation: self.next()?,
        };
        self.ports[slot] = Some(endpoint);
        self.defaults[direction as usize].get_or_insert(endpoint);
        Some(endpoint)
    }
    pub fn default_for(&self, d: Direction) -> Option<Endpoint> {
        self.defaults[d as usize]
    }
    /// Owner control only. Existing sessions keep their original endpoint.
    pub fn select_default(&mut self, e: Endpoint) -> bool {
        if !self.ports.contains(&Some(e)) {
            return false;
        }
        self.defaults[e.direction as usize] = Some(e);
        true
    }
    pub fn unplug(&mut self, e: Endpoint) -> bool {
        let Some(i) = self.ports.iter().position(|p| *p == Some(e)) else {
            return false;
        };
        self.ports[i] = None;
        for s in &mut self.streams {
            if s.is_some_and(|s| s.endpoint == e) {
                *s = None
            }
        }
        if self.default_for(e.direction) == Some(e) {
            let fallback = self.enumerate().find(|p| p.direction == e.direction);
            self.defaults[e.direction as usize] = fallback;
        }
        true
    }
    pub fn open(
        &mut self,
        client: u64,
        e: Endpoint,
        grant: u64,
        auth: &impl Grants,
    ) -> Option<u64> {
        if !self.ports.contains(&Some(e)) || !auth.permits(client, e, grant) {
            return None;
        }
        let slot = self.streams.iter().position(Option::is_none)?;
        let serial = self.next()?;
        self.streams[slot] = Some(Session {
            serial,
            client,
            endpoint: e,
            grant,
        });
        Some(serial)
    }
    pub fn transfer(
        &mut self,
        client: u64,
        stream: u64,
        d: Direction,
        auth: &impl Grants,
    ) -> Option<Endpoint> {
        let slot = self
            .streams
            .iter_mut()
            .find(|s| s.is_some_and(|s| s.serial == stream && s.client == client))?;
        let s = (*slot)?;
        if !auth.permits(client, s.endpoint, s.grant) {
            *slot = None;
            return None;
        }
        (s.endpoint.direction == d).then_some(s.endpoint)
    }
    /// Deliver one bounded diagnostic-format period to the authorized consumer.
    /// The driver initializes the entire buffer before any data is returned.
    pub fn capture_period(
        &mut self,
        client: u64,
        stream: u64,
        auth: &impl Grants,
        source: impl FnOnce(Endpoint, &mut [i16; 48]) -> Option<()>,
    ) -> Option<[i16; 48]> {
        let endpoint = self.transfer(client, stream, Direction::Input, auth)?;
        let mut samples = [0; 48];
        source(endpoint, &mut samples)?;
        (self.transfer(client, stream, Direction::Input, auth) == Some(endpoint)).then_some(samples)
    }
    pub fn play_period(
        &mut self,
        client: u64,
        stream: u64,
        auth: &impl Grants,
        samples: &[i16; 48],
        sink: impl FnOnce(Endpoint, &[i16; 48]) -> Option<()>,
    ) -> Option<()> {
        let endpoint = self.transfer(client, stream, Direction::Output, auth)?;
        sink(endpoint, samples)?;
        (self.transfer(client, stream, Direction::Output, auth) == Some(endpoint)).then_some(())
    }
    pub fn close(&mut self, client: u64, stream: u64) -> bool {
        let Some(slot) = self
            .streams
            .iter_mut()
            .find(|s| s.is_some_and(|s| s.serial == stream && s.client == client))
        else {
            return false;
        };
        *slot = None;
        true
    }
}
#[cfg(test)]
extern crate self as mrml_audio_routing;
#[cfg(test)]
mod scenario;
#[test]
fn simultaneous_routes_and_capture_withdrawal() {
    assert_eq!(scenario::exercise(73), Some(48 * 73 + 1128));
}
