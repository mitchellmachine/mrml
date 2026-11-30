//! Decoder-to-seat route. Only a fresh press decoded from an authorized
//! interrupt-IN report can enter this connection's desktop inbox.
use super::{KeyboardReportRoute, RouteError};
use mrml_input_usb_keyboard::{BootKeyStream, BootKeyboard, KeyPress};
use mrml_kernel::{
    Capability, CapabilitySpace, ControlEvent, Endpoint, IsolationAdmissionTable,
    IsolationPlacement, ObjectId, Rights, RoutedIsolationService, TaskId, TaskRuntime,
    TaskRuntimeError, TotalMicrovmClass,
};

pub struct KeyboardInputRoute<'a> {
    reports: KeyboardReportRoute<'a>,
    desktop: &'a RoutedIsolationService<TaskId>,
    signal: Capability,
    endpoint: Endpoint,
    endpoint_object: ObjectId,
    next_sequence: u64,
    stream: BootKeyStream,
}

impl<'a> KeyboardInputRoute<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn bind<const D: usize, const C: usize, const T: usize, const P: usize>(
        reports: KeyboardReportRoute<'a>,
        desktop: &'a RoutedIsolationService<TaskId>,
        endpoint_object: ObjectId,
        signal: Capability,
        protocol: BootKeyboard,
        admission: &IsolationAdmissionTable<D>,
        platform_caps: &CapabilitySpace<C>,
        runtime: &TaskRuntime<T, P>,
    ) -> Result<Self, RouteError> {
        if endpoint_object.0 == 0
            || endpoint_object == reports.endpoint_object
            || endpoint_object == reports.controller.device_object
            || [reports.driver, reports.decoder]
                .into_iter()
                .any(|upstream| {
                    desktop.domain() == upstream.domain()
                        || desktop.endpoint() == upstream.endpoint()
                })
        {
            return Err(RouteError::WrongRoute);
        }
        let route = Self {
            reports,
            desktop,
            signal,
            endpoint: Endpoint::new(endpoint_object),
            endpoint_object,
            next_sequence: 1,
            stream: BootKeyStream::new(protocol),
        };
        route.check(admission, platform_caps, runtime)?;
        Ok(route)
    }

    fn check<const D: usize, const C: usize, const T: usize, const P: usize>(
        &self,
        admission: &IsolationAdmissionTable<D>,
        platform_caps: &CapabilitySpace<C>,
        runtime: &TaskRuntime<T, P>,
    ) -> Result<(), RouteError> {
        self.reports.check(admission, platform_caps, runtime)?;
        if !self.desktop.is_live_in(admission)
            || self.desktop.spec().class() != TotalMicrovmClass::MicrovmEligible
            || self.desktop.spec().placement() != IsolationPlacement::Microvm
        {
            return Err(RouteError::WrongRoute);
        }
        runtime
            .capabilities(*self.desktop.endpoint())
            .map_err(RouteError::Runtime)?;
        runtime
            .authorize_capability_exact(
                *self.reports.decoder.endpoint(),
                self.signal,
                Rights::SIGNAL,
                self.endpoint_object,
            )
            .map_err(RouteError::Runtime)
    }

    /// Invalidate both inboxes and the decoder's edge history. The supervisor
    /// still owns retirement and resource teardown.
    pub fn withdraw(&mut self) {
        self.reports.withdraw();
        self.stream.reset();
    }

    pub fn forward_report<const D: usize, const C: usize, const T: usize, const P: usize>(
        &mut self,
        admission: &IsolationAdmissionTable<D>,
        caps: &CapabilitySpace<C>,
        runtime: &mut TaskRuntime<T, P>,
        report: [u8; 8],
    ) -> Result<(), RouteError> {
        let result = self
            .check(admission, caps, runtime)
            .and_then(|_| self.reports.forward(admission, caps, runtime, report));
        if result.is_err() {
            self.withdraw();
        }
        result
    }

    /// One bounded dispatch of the USB keyboard decoder, consuming its
    /// kernel inbox and transmitting any new press to the desktop task.
    pub fn dispatch_decoder<const D: usize, const C: usize, const T: usize, const P: usize>(
        &mut self,
        admission: &IsolationAdmissionTable<D>,
        caps: &CapabilitySpace<C>,
        runtime: &mut TaskRuntime<T, P>,
    ) -> Result<(), RouteError> {
        let result = (|| {
            self.check(admission, caps, runtime)?;
            let Some(report) = self.reports.poll(admission, caps, runtime)? else {
                return Ok(());
            };
            let Some(press) = self
                .stream
                .ingest(&report)
                .map_err(RouteError::InvalidReport)?
            else {
                return Ok(());
            };
            let mut record = [0u8; 10];
            record[..8].copy_from_slice(&self.reports.generation.to_le_bytes());
            record[8..].copy_from_slice(&[press.usage, press.modifiers]);
            runtime
                .deliver_ipc(
                    *self.reports.decoder.endpoint(),
                    *self.desktop.endpoint(),
                    &mut self.endpoint,
                    self.signal,
                    &record,
                    &[],
                )
                .map_err(RouteError::Runtime)?;
            Ok(())
        })();
        if result.is_err() {
            self.withdraw();
        }
        result
    }

    /// Consume a press for the ordinary desktop seat, never a trusted
    /// prompt. Desktop focus and the terminal launch policy still apply.
    pub fn poll_seat<const D: usize, const C: usize, const T: usize, const P: usize>(
        &mut self,
        admission: &IsolationAdmissionTable<D>,
        caps: &CapabilitySpace<C>,
        runtime: &mut TaskRuntime<T, P>,
    ) -> Result<Option<KeyPress>, RouteError> {
        let result = (|| {
            self.check(admission, caps, runtime)?;
            let message = match runtime.receive_control(*self.desktop.endpoint()) {
                Ok(ControlEvent::Message(message)) => message,
                Err(TaskRuntimeError::InboxEmpty) => return Ok(None),
                Err(error) => return Err(RouteError::Runtime(error)),
                Ok(ControlEvent::PeerDied(_)) => return Err(RouteError::WrongRoute),
            };
            let record: &[u8; 10] = message
                .message()
                .payload()
                .try_into()
                .map_err(|_| RouteError::InvalidRecord)?;
            if message.sender() != *self.reports.decoder.endpoint()
                || message.endpoint() != self.endpoint_object
                || record[..8] != self.reports.generation.to_le_bytes()
                || message.message().authorize_no_capabilities().is_err()
            {
                return Err(RouteError::InvalidRecord);
            }
            if message.sequence() != self.next_sequence {
                return Err(RouteError::StreamGap);
            }
            self.next_sequence = self
                .next_sequence
                .checked_add(1)
                .ok_or(RouteError::StreamGap)?;
            Ok(Some(KeyPress {
                usage: record[8],
                modifiers: record[9],
            }))
        })();
        if result.is_err() {
            self.withdraw();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PciObservation, XhciRouteBinding};
    use core::num::NonZeroU64;
    use mrml_desktop::{Desktop, Key, TerminalRoute, seat};
    use mrml_kernel::{
        DeviceAddress, IsolationMode, IsolationServiceSpec, PhysAddr, Priority,
        arch::x86_64::UserContext, prepare_isolation_service_route,
    };
    use mrml_terminal_probe::CliShell;

    struct Shell(Option<CliShell>);

    impl TerminalRoute for Shell {
        fn launch_terminal(&mut self) -> Result<NonZeroU64, mrml_desktop::RouteError> {
            self.0 = Some(CliShell::new());
            Ok(NonZeroU64::MIN)
        }

        fn send_key(
            &mut self,
            route: NonZeroU64,
            key: Key,
        ) -> Result<(), mrml_desktop::RouteError> {
            if route != NonZeroU64::MIN {
                return Err(mrml_desktop::RouteError::Retired);
            }
            self.0
                .as_mut()
                .ok_or(mrml_desktop::RouteError::Retired)?
                .key(key);
            Ok(())
        }

        fn retire_terminal(&mut self, route: NonZeroU64) -> Result<(), mrml_desktop::RouteError> {
            if route != NonZeroU64::MIN {
                return Err(mrml_desktop::RouteError::Retired);
            }
            self.0 = None;
            Ok(())
        }
    }

    #[test]
    fn usb_reports_use_two_kernel_inboxes_and_respect_desktop_focus() {
        let mut runtime = TaskRuntime::<3, 4>::new(1_000, 1).unwrap();
        let mut admission =
            IsolationAdmissionTable::<3>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
        let mut launch = |id| {
            let ctx = UserContext::new(
                PhysAddr::new(0x10_0000 + id * 0x1000).unwrap(),
                0x40_0000,
                0x7000_0000,
            )
            .unwrap();
            let task = runtime.create(Priority::NORMAL, ctx).unwrap();
            let spec = IsolationServiceSpec::new(
                ObjectId(id),
                ObjectId(10 + id),
                1,
                1,
                1,
                1,
                TotalMicrovmClass::MicrovmEligible,
                IsolationPlacement::Microvm,
            )
            .unwrap();
            prepare_isolation_service_route(&mut admission, spec)
                .unwrap()
                .commit(&mut admission, task)
                .ok()
                .unwrap()
        };
        let driver = launch(1);
        let decoder = launch(2);
        let desktop_task = launch(3);
        let mut caps = CapabilitySpace::<1>::new();
        let device = ObjectId(21);
        let reports_endpoint = ObjectId(22);
        let seat_endpoint = ObjectId(23);
        let binding = XhciRouteBinding {
            controller: PciObservation {
                address: DeviceAddress::new(0, 0, 20, 0).unwrap(),
                vendor: 0x8086,
                device: 0x02ed,
                class_revision: 0x0c03_3000,
                incarnation: 1,
            },
            device_object: device,
            device_control: caps.insert(device, Rights::CONTROL).unwrap(),
            spec: driver.spec(),
        };
        let report_signal = runtime
            .capabilities_mut(*driver.endpoint())
            .unwrap()
            .insert(reports_endpoint, Rights::SIGNAL)
            .unwrap();
        let seat_signal = runtime
            .capabilities_mut(*decoder.endpoint())
            .unwrap()
            .insert(seat_endpoint, Rights::SIGNAL)
            .unwrap();
        let reports = KeyboardReportRoute::bind(
            &driver,
            &decoder,
            &admission,
            &caps,
            binding,
            reports_endpoint,
            report_signal,
            1,
            &runtime,
        )
        .unwrap();
        let mut route = KeyboardInputRoute::bind(
            reports,
            &desktop_task,
            seat_endpoint,
            seat_signal,
            BootKeyboard::bind(3, 1, 1, true).unwrap(),
            &admission,
            &caps,
            &runtime,
        )
        .unwrap();
        let mut desktop = Desktop::new(480, 280).unwrap();
        let mut shell = Shell(None);
        let report = |usage| [0, 0, usage, 0, 0, 0, 0, 0];

        // Initial focus is not the terminal: 'z' must not be delivered to
        // CLISHELL. Enter opens it, then the real policy handles "echo hi".
        for usage in [
            0, 29, 0, 0x28, 0, 8, 0, 6, 0, 11, 0, 18, 0, 44, 0, 11, 0, 12, 0, 0x28, 0,
        ] {
            route
                .forward_report(&admission, &caps, &mut runtime, report(usage))
                .unwrap();
            route
                .dispatch_decoder(&admission, &caps, &mut runtime)
                .unwrap();
            if let Some(event) = route
                .poll_seat(&admission, &caps, &mut runtime)
                .unwrap()
                .and_then(seat::usb_keyboard)
            {
                desktop.event(event, &mut shell).unwrap();
            }
        }
        assert_eq!(shell.0.as_ref().unwrap().output(), ['h', 'i']);
        assert_eq!(desktop.diagnostics().keys_delivered, 8);
        // An already queued press is unusable after the upstream driver
        // loses its signal capability, even if the decoder's cap remains.
        route
            .forward_report(&admission, &caps, &mut runtime, report(4))
            .unwrap();
        route
            .dispatch_decoder(&admission, &caps, &mut runtime)
            .unwrap();
        runtime
            .revoke_capability(*driver.endpoint(), report_signal)
            .unwrap();
        assert!(route.poll_seat(&admission, &caps, &mut runtime).is_err());
        assert_eq!(
            route.poll_seat(&admission, &caps, &mut runtime),
            Err(RouteError::Withdrawn)
        );
        assert!(shell.0.as_ref().unwrap().input().is_empty());
    }
}
