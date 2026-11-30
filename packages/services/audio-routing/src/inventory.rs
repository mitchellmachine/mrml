//! Broker-side inventory ingress. One receiver belongs to one authenticated
//! driver session and its assigned logical port and direction. The wire record
//! carries a connection generation; it cannot choose a port or grant PCM access.
use crate::{Direction, Endpoint, Router};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    Attach(u64),
    Withdraw(u64),
}
impl Event {
    pub fn encode(self) -> [u8; 10] {
        let (kind, generation) = match self {
            Self::Attach(g) => (1, g),
            Self::Withdraw(g) => (2, g),
        };
        let mut bytes = [0; 10];
        bytes[0] = 1;
        bytes[1] = kind;
        bytes[2..].copy_from_slice(&generation.to_le_bytes());
        bytes
    }
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let [1, kind, rest @ ..] = bytes else {
            return None;
        };
        let generation = u64::from_le_bytes(rest.try_into().ok()?);
        if generation == 0 {
            return None;
        }
        match kind {
            1 => Some(Self::Attach(generation)),
            2 => Some(Self::Withdraw(generation)),
            _ => None,
        }
    }
}
pub struct Publisher {
    port: u16,
    direction: Direction,
    generation: u64,
    announced: Option<Endpoint>,
    closed: bool,
}
impl Publisher {
    pub fn new(port: u16, direction: Direction) -> Self {
        Self {
            port,
            direction,
            generation: 0,
            announced: None,
            closed: false,
        }
    }
    /// Serial delivery on the authenticated peer connection. Replayed attach
    /// after withdrawal cannot reopen a stream. Replacement requires withdrawal.
    pub fn receive<const P: usize, const S: usize>(
        &mut self,
        bytes: &[u8],
        router: &mut Router<P, S>,
    ) -> bool {
        if self.closed {
            return false;
        }
        match Event::decode(bytes) {
            Some(Event::Attach(g)) if g == self.generation => self.announced.is_some(),
            Some(Event::Attach(g)) if g > self.generation && self.announced.is_none() => {
                let Some(endpoint) = router.attach(self.port, self.direction) else {
                    return false;
                };
                self.generation = g;
                self.announced = Some(endpoint);
                true
            }
            Some(Event::Withdraw(g)) if g == self.generation => {
                self.withdraw(router);
                true
            }
            _ => false,
        }
    }
    fn withdraw<const P: usize, const S: usize>(&mut self, router: &mut Router<P, S>) {
        if let Some(endpoint) = self.announced.take() {
            router.unplug(endpoint);
        }
    }
    pub fn disconnect<const P: usize, const S: usize>(&mut self, router: &mut Router<P, S>) {
        self.closed = true;
        self.withdraw(router);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn old_event_cannot_withdraw_replacement_or_reopen_disconnected_session() {
        let mut directory = Router::<2, 2>::default();
        let mut mic = Publisher::new(7, Direction::Input);
        let mut speaker = Publisher::new(7, Direction::Output);
        let attach = Event::Attach(19).encode();
        let withdraw = Event::Withdraw(19).encode();
        assert!(mic.receive(&attach, &mut directory) && speaker.receive(&attach, &mut directory));
        let original = directory.default_for(Direction::Input);
        assert!(mic.receive(&attach, &mut directory));
        assert!(!mic.receive(&Event::Attach(20).encode(), &mut directory));
        assert!(mic.receive(&withdraw, &mut directory));
        assert!(!mic.receive(&attach, &mut directory));
        assert!(mic.receive(&Event::Attach(20).encode(), &mut directory));
        assert_ne!(directory.default_for(Direction::Input), original);
        assert!(!mic.receive(&withdraw, &mut directory));
        mic.disconnect(&mut directory);
        assert_eq!(directory.default_for(Direction::Input), None);
        assert!(directory.default_for(Direction::Output).is_some());
        assert!(!mic.receive(&Event::Attach(21).encode(), &mut directory));
        for size in 0..attach.len() {
            assert!(Event::decode(&attach[..size]).is_none())
        }
        assert!(Event::decode(&Event::Withdraw(0).encode()).is_none());
    }
}
