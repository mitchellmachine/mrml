//! Host-controlled, disposable device transport. Every request takes an
//! ordinary task inbox round trip, including focus from a Braille routing key.
use super::{Result, checked};
use mrml_kernel::{
    Capability, ControlEvent, DeadlineVmBackend, Endpoint, IoReadCompleter, ObjectId, PhysAddr,
    Priority, Rights, TaskId, TaskRuntime, VmDeadlineOutcome, VmExit, arch::x86_64::UserContext,
};

struct Binding {
    endpoint: Endpoint,
    object: ObjectId,
    signal: Capability,
}

pub struct Devices {
    runtime: TaskRuntime<2, 8>,
    controller: TaskId,
    pub desktop: TaskId,
    inspect: Binding,
    screen: Option<Binding>,
    keyboard: Option<Binding>,
    routing: Option<Binding>,
    interaction: Option<Binding>,
}

impl Devices {
    pub fn new(act: bool, local_input: bool, video: bool) -> Result<Self> {
        let mut runtime = checked(TaskRuntime::<2, 8>::new(1000, 10))?;
        let mut task = |page| {
            let context = checked(UserContext::new(
                checked(PhysAddr::new(page))?,
                0x40_0000,
                0x70_0000,
            ))?;
            checked(runtime.create(Priority::NORMAL, context))
        };
        let controller = task(0x10_0000)?;
        let desktop = task(0x11_0000)?;
        let mut bind = |object| -> Result<Binding> {
            let signal = checked(
                checked(runtime.capabilities_mut(controller))?.insert(object, Rights::SIGNAL),
            )?;
            Ok(Binding {
                object,
                signal,
                endpoint: Endpoint::new(object),
            })
        };
        let inspect = bind(ObjectId(0xad01))?;
        let screen = video.then(|| bind(ObjectId(0xad02))).transpose()?;
        let keyboard = local_input.then(|| bind(ObjectId(0xad03))).transpose()?;
        let interaction = act.then(|| bind(ObjectId(0xad05))).transpose()?;
        let routing = local_input.then(|| bind(ObjectId(0xad04))).transpose()?;
        Ok(Self {
            runtime,
            controller,
            desktop,
            inspect,
            screen,
            keyboard,
            routing,
            interaction,
        })
    }

    fn deliver(&mut self, command: [u8; 4], revision: u32) -> Result<[u32; 2]> {
        let binding = match command[0] {
            1 | 5 => Some(&mut self.inspect),
            2 => self.screen.as_mut(),
            3 => self.keyboard.as_mut(),
            4 => self.routing.as_mut(),
            6 | 7 => self.interaction.as_mut(),
            _ => None,
        }
        .ok_or("device capability unavailable")?;
        let mut data = [0; 8];
        data[..4].copy_from_slice(&command);
        data[4..].copy_from_slice(&revision.to_le_bytes());
        let sequence = checked(self.runtime.deliver_ipc(
            self.controller,
            self.desktop,
            &mut binding.endpoint,
            binding.signal,
            &data,
            &[],
        ))?;
        let ControlEvent::Message(envelope) = checked(self.runtime.receive_control(self.desktop))?
        else {
            return Err("unexpected task event".into());
        };
        if envelope.sender() != self.controller
            || envelope.endpoint() != binding.object
            || envelope.sequence() != sequence
            || envelope.message().authorize_no_capabilities().is_err()
        {
            return Err("stale IPC envelope".into());
        }
        let payload: &[u8; 8] = envelope
            .message()
            .payload()
            .try_into()
            .map_err(|_| "invalid device message")?;
        Ok([
            u32::from_le_bytes(payload[..4].try_into().unwrap()),
            u32::from_le_bytes(payload[4..].try_into().unwrap()),
        ])
    }

    pub fn exchange<G: DeadlineVmBackend + IoReadCompleter>(
        &mut self,
        guest: &mut G,
        command: [u8; 4],
        revision: u32,
        limit: usize,
    ) -> Result<Vec<u8>>
    where
        G::Error: std::fmt::Debug,
    {
        for value in self.deliver(command, revision)? {
            match checked(guest.run_with_deadline(0, 1_000_000))? {
                VmDeadlineOutcome::Exit(VmExit::Io {
                    port: 0x506,
                    size: 4,
                    write: false,
                    ..
                }) => checked(guest.complete_io_read(0, 0x506, 4, value))?,
                exit => return Err(format!("unexpected desktop input exit {exit:?}")),
            }
        }
        let mut read = || match checked(guest.run_with_deadline(0, 1_000_000))? {
            VmDeadlineOutcome::Exit(VmExit::Io {
                port: 0x507,
                size: 4,
                write: true,
                value,
            }) => Ok(value),
            exit => Err(format!("unexpected desktop output exit {exit:?}")),
        };
        let bytes = read()? as usize;
        if bytes == 0 || bytes > limit {
            return Err("rejected or oversized device reply".into());
        }
        let mut payload = vec![0; bytes];
        for chunk in payload.chunks_mut(4) {
            let word = read()?.to_le_bytes();
            if word[chunk.len()..].iter().any(|&b| b != 0) {
                return Err("noncanonical tail".into());
            }
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inspection_cannot_signal_video_keyboard_or_routing() {
        let mut devices = Devices::new(false, false, false).unwrap();
        assert!(devices.deliver([1, 0, 0, 0], 1).is_ok());
        for op in [2, 3, 4, 6, 7, 255] {
            assert!(devices.deliver([op, 0, 0, 0], 1).is_err());
        }
        let mut agent = Devices::new(true, false, false).unwrap();
        assert!(agent.deliver([6, 5, 0, 0], 1).is_ok());
        for op in [2, 3, 4] {
            assert!(agent.deliver([op, 0, 0, 0], 1).is_err());
        }
        let mut full = Devices::new(true, true, true).unwrap();
        let route = full.routing.as_ref().unwrap().signal;
        full.runtime
            .revoke_capability(full.controller, route)
            .unwrap();
        assert!(full.deliver([4, 5, 0, 0], 1).is_err());
        assert!(full.deliver([1, 0, 0, 0], 1).is_ok());
    }
}
