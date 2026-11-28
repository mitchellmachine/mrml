//! Polled direct full-speed boot keyboard transport, over an assigned controller.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootKeyboardEndpoint {
    pub configuration: u8,
    pub interface: u8,
    pub address: u8,
    pub interval_frames: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InterruptInDma {
    pub ring: u64,
    pub report: u64,
}

pub struct KeyboardPipe<'a, P: Platform> {
    controller: &'a mut Controller<P>,
    dma: InterruptInDma,
    endpoint: BootKeyboardEndpoint,
    dci: u8,
    port: u8,
    position: u8,
    boot: bool,
    ticks: u32,
}

impl<P: Platform> Controller<P> {
    /// Configure a descriptor-validated full-speed, eight-byte interrupt-IN
    /// endpoint selected by the owning driver for this exact connection.
    /// The caller must select it from the configuration copied from this
    /// slot, not from policy or another attached device.
    pub fn configure_boot_keyboard(
        &mut self,
        endpoint: BootKeyboardEndpoint,
        dma: InterruptInDma,
        ticks: u32,
    ) -> Result<KeyboardPipe<'_, P>, Error<P::Error>> {
        if self.faulted {
            return Err(Error::Faulted);
        }
        let (dev, port, position) = self.control.ok_or(Error::InvalidPort)?;
        if self.bulk_configured || position > 12 || self.commands >= 15 {
            return Err(Error::QueueExhausted);
        }
        if endpoint.address & 0xf0 != 0x80
            || endpoint.address & 15 == 0
            || endpoint.configuration == 0
            || endpoint.interval_frames == 0
            || self.port_status(port)?.speed_id != FULL_SPEED_ID
        {
            return Err(Error::Unsupported);
        }
        let dci = (endpoint.address & 15) * 2 + 1;
        let stride = self.registers.context_bytes;
        validate_ranges::<P::Error>(
            &[
                (self.dma.device_contexts, 16),
                (self.dma.command_ring, RING_BYTES),
                (self.dma.event_segments, 16),
                (self.dma.event_ring, RING_BYTES),
                (dev.input_context, 33 * stride as u64),
                (dev.output_context, 32 * stride as u64),
                (dev.control_ring, RING_BYTES),
                (dev.control_buffer, 256),
                (dma.ring, RING_BYTES),
                (dma.report, 8),
            ],
            self.registers.address64,
            self.assignment,
        )?;
        self.faulted = true;
        self.require_same_connection(port)?;
        let mut input = [0; 33 * 64];
        input[4..8].copy_from_slice(&(1u32 | (1 << dci)).to_le_bytes());
        let slot = &mut input[stride..2 * stride];
        self.platform
            .dma_read(dev.output_context, &mut slot[..12])
            .map_err(Error::Platform)?;
        let value = u32::from_le_bytes(slot[..4].try_into().unwrap());
        slot[..4].copy_from_slice(&((value & 0x07ff_ffff) | (u32::from(dci) << 27)).to_le_bytes());
        let start = (usize::from(dci) + 1) * stride;
        let ep = &mut input[start..start + stride];
        let interval = endpoint.interval_frames.ilog2() + 3;
        ep[..4].copy_from_slice(&(interval << 16).to_le_bytes());
        ep[4..8].copy_from_slice(&((8u32 << 16) | (7 << 3) | (3 << 1)).to_le_bytes());
        ep[8..16].copy_from_slice(&(dma.ring | 1).to_le_bytes());
        ep[16..20].copy_from_slice(&((8u32 << 16) | 8).to_le_bytes());
        self.platform
            .dma_write(dma.ring, &[0; RING_BYTES as usize])
            .map_err(Error::Platform)?;
        self.platform
            .dma_write(dev.input_context, &input[..33 * stride])
            .map_err(Error::Platform)?;
        if self.issue_command(dev.input_context, (12 << 10) | (1 << 24), ticks)? != 1 {
            return Err(Error::UnexpectedEvent);
        }
        self.keyboard_control([0, 9, endpoint.configuration, 0, 0, 0, 0, 0], ticks)?;
        self.bulk_configured = true;
        self.faulted = false;
        Ok(KeyboardPipe {
            controller: self,
            dma,
            endpoint,
            dci,
            port,
            position: 0,
            boot: false,
            ticks,
        })
    }

    fn keyboard_control(&mut self, setup: [u8; 8], ticks: u32) -> Result<(), Error<P::Error>> {
        let (dev, port, position) = self.control.ok_or(Error::InvalidPort)?;
        if position > 14 {
            return Err(Error::QueueExhausted);
        }
        self.require_same_connection(port)?;
        let trb = dev.control_ring + u64::from(position) * TRB_BYTES;
        self.write_trb(trb + 16, 0, 0, (4 << 10) | (1 << 16) | (1 << 5) | 1)?;
        self.write_trb(trb, u64::from_le_bytes(setup), 8, (2 << 10) | (1 << 6) | 1)?;
        self.platform.publish_dma().map_err(Error::Platform)?;
        self.write(self.registers.doorbell + 4, 1)?;
        self.complete_transfer(trb + 16, 1, ticks)?;
        self.require_same_connection(port)?;
        self.control = Some((dev, port, position + 2));
        Ok(())
    }
}

impl<P: Platform> KeyboardPipe<'_, P> {
    /// Admit exactly the boot protocol request for the selected interface.
    pub fn select_boot_protocol(&mut self, setup: [u8; 8]) -> Result<(), Error<P::Error>> {
        let c = &mut self.controller;
        if c.faulted {
            return Err(Error::Faulted);
        }
        if self.boot || setup != [0x21, 0x0b, 0, 0, self.endpoint.interface, 0, 0, 0] {
            return Err(Error::Unsupported);
        }
        c.faulted = true;
        c.keyboard_control(setup, self.ticks)?;
        self.boot = true;
        c.faulted = false;
        Ok(())
    }

    /// Fetch exactly one report. No retry after a timeout or bad completion;
    /// the controller owner must retire the session. The demo queue does not wrap.
    pub fn report(&mut self) -> Result<[u8; 8], Error<P::Error>> {
        let c = &mut self.controller;
        if c.faulted {
            return Err(Error::Faulted);
        }
        if !self.boot {
            return Err(Error::Unsupported);
        }
        if self.position >= 15 {
            return Err(Error::QueueExhausted);
        }
        c.faulted = true;
        c.require_same_connection(self.port)?;
        let trb = self.dma.ring + u64::from(self.position) * TRB_BYTES;
        c.write_trb(trb, self.dma.report, 8, (1 << 10) | (1 << 5) | (1 << 2) | 1)?;
        c.platform.publish_dma().map_err(Error::Platform)?;
        c.write(c.registers.doorbell + 4, u32::from(self.dci))?;
        c.complete_transfer(trb, self.dci, self.ticks)?;
        let mut report = [0; 8];
        c.platform
            .dma_read(self.dma.report, &mut report)
            .map_err(Error::Platform)?;
        c.require_same_connection(self.port)?;
        self.position += 1;
        c.faulted = false;
        Ok(report)
    }
}
