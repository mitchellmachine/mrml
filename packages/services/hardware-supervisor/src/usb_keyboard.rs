//! Capability-bound IPC for a single boot-protocol HID stream.
//!
//! The platform must first own the controller and contain its DMA. After a
//! successful SET_PROTOCOL, the supervisor binds these exact admitted tasks
//! and grants the driver only a SIGNAL capability for this route's endpoint.
//! This adapter never grants hardware access or starts either VM.

mod seat;
pub use seat::KeyboardInputRoute;

use crate::XhciRouteBinding;
use mrml_kernel::{
    Capability, CapabilitySpace, ControlEvent, Endpoint, IsolationAdmissionTable, IsolationMode,
    IsolationPlacement, ObjectId, Rights, RoutedIsolationService, TaskId, TaskRuntime,
    TaskRuntimeError, TotalMicrovmClass,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteError {
    WrongRoute,
    Withdrawn,
    StreamGap,
    InvalidRecord,
    InvalidReport(mrml_input_usb_keyboard::KeyboardError),
    Runtime(TaskRuntimeError),
}

/// The endpoint, connection and generation are selected by the supervisor,
/// not the USB device. Use a fresh endpoint for each new connection.
pub struct KeyboardReportRoute<'a> {
    driver: &'a RoutedIsolationService<TaskId>,
    decoder: &'a RoutedIsolationService<TaskId>,
    controller: XhciRouteBinding,
    endpoint_object: ObjectId,
    signal: Capability,
    endpoint: Endpoint,
    generation: u64,
    next_sequence: u64,
    active: bool,
}

impl<'a> KeyboardReportRoute<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn bind<const D: usize, const C: usize, const T: usize, const P: usize>(
        driver: &'a RoutedIsolationService<TaskId>,
        decoder: &'a RoutedIsolationService<TaskId>,
        admission: &IsolationAdmissionTable<D>,
        platform_caps: &CapabilitySpace<C>,
        controller: XhciRouteBinding,
        endpoint_object: ObjectId,
        signal: Capability,
        generation: u64,
        runtime: &TaskRuntime<T, P>,
    ) -> Result<Self, RouteError> {
        if generation == 0
            || endpoint_object.0 == 0
            || !controller.controller.is_xhci()
            || controller.controller.incarnation == 0
            || controller.device_object.0 == 0
            || endpoint_object == controller.device_object
            || driver.spec() != controller.spec
            || driver.domain() == decoder.domain()
            || driver.endpoint() == decoder.endpoint()
        {
            return Err(RouteError::WrongRoute);
        }
        let route = Self {
            driver,
            decoder,
            controller,
            endpoint_object,
            signal,
            endpoint: Endpoint::new(endpoint_object),
            generation,
            next_sequence: 1,
            active: true,
        };
        route.check(admission, platform_caps, runtime)?;
        Ok(route)
    }

    /// Stop admission of new reports and invalidate the state behind already
    /// queued reports. Runtime grants must still be torn down by their owner.
    pub fn withdraw(&mut self) {
        self.active = false;
    }

    fn check<const D: usize, const C: usize, const T: usize, const P: usize>(
        &self,
        admission: &IsolationAdmissionTable<D>,
        platform_caps: &CapabilitySpace<C>,
        runtime: &TaskRuntime<T, P>,
    ) -> Result<(), RouteError> {
        if !self.active {
            return Err(RouteError::Withdrawn);
        }
        if admission.mode() != IsolationMode::TotalMicrovm
            || ![self.driver, self.decoder].into_iter().all(|route| {
                route.is_live_in(admission)
                    && route.spec().class() == TotalMicrovmClass::MicrovmEligible
                    && route.spec().placement() == IsolationPlacement::Microvm
            })
            || platform_caps.authorize_exact(self.controller.device_control, Rights::CONTROL)
                != Ok(self.controller.device_object)
        {
            return Err(RouteError::WrongRoute);
        }
        runtime
            .authorize_capability_exact(
                *self.driver.endpoint(),
                self.signal,
                Rights::SIGNAL,
                self.endpoint_object,
            )
            .map_err(RouteError::Runtime)?;
        runtime
            .capabilities(*self.decoder.endpoint())
            .map_err(RouteError::Runtime)?;
        Ok(())
    }

    /// Transfer one successful full interrupt-IN report. Overflow or a revoked
    /// endpoint invalidates the route. The transport owner must call
    /// withdraw on a disconnect or an indeterminate transfer before
    /// forwarding again; a dropped release must not become a key edge.
    pub fn forward<const D: usize, const C: usize, const T: usize, const P: usize>(
        &mut self,
        admission: &IsolationAdmissionTable<D>,
        platform_caps: &CapabilitySpace<C>,
        runtime: &mut TaskRuntime<T, P>,
        report: [u8; 8],
    ) -> Result<(), RouteError> {
        let result = (|| {
            self.check(admission, platform_caps, runtime)?;
            let mut record = [0u8; 16];
            record[..8].copy_from_slice(&self.generation.to_le_bytes());
            record[8..].copy_from_slice(&report);
            runtime
                .deliver_ipc(
                    *self.driver.endpoint(),
                    *self.decoder.endpoint(),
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

    /// Consume the decoder task's kernel inbox, not a host mailbox. Only an
    /// exact driver task, this connection, and the next sequence are accepted.
    /// Empty polls are harmless. An unrelated or malformed record fails closed.
    pub fn poll<const D: usize, const C: usize, const T: usize, const P: usize>(
        &mut self,
        admission: &IsolationAdmissionTable<D>,
        platform_caps: &CapabilitySpace<C>,
        runtime: &mut TaskRuntime<T, P>,
    ) -> Result<Option<[u8; 8]>, RouteError> {
        let result = (|| {
            self.check(admission, platform_caps, runtime)?;
            let message = match runtime.receive_control(*self.decoder.endpoint()) {
                Ok(ControlEvent::Message(message)) => message,
                Err(TaskRuntimeError::InboxEmpty) => return Ok(None),
                Err(error) => return Err(RouteError::Runtime(error)),
                Ok(ControlEvent::PeerDied(_)) => return Err(RouteError::WrongRoute),
            };
            let record: &[u8; 16] = message
                .message()
                .payload()
                .try_into()
                .map_err(|_| RouteError::InvalidRecord)?;
            if message.sender() != *self.driver.endpoint()
                || message.endpoint() != self.endpoint_object
                || record[..8] != self.generation.to_le_bytes()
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
            Ok(Some(record[8..].try_into().expect("fixed report length")))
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
    use mrml_input_usb_keyboard::{BootKeyStream, BootKeyboard, KeyPress};
    use mrml_kernel::{
        IsolationServiceSpec, PhysAddr, Priority, arch::x86_64::UserContext,
        prepare_isolation_service_route,
    };

    const REPORT: [u8; 8] = [0, 0, 4, 0, 0, 0, 0, 0];
    const DEVICE: ObjectId = ObjectId(89);
    const ENDPOINT: ObjectId = ObjectId(90);
    const OTHER: ObjectId = ObjectId(91);

    #[derive(Clone, Copy)]
    enum Scenario {
        Delivery,
        Withdraw,
        RevokeSignal,
        RevokeDevice,
        Retire,
        Backpressure,
        WrongEndpoint,
    }

    fn exercise(scenario: Scenario) {
        let mut runtime = TaskRuntime::<2, 4>::new(1_000, 1).unwrap();
        let mut admission =
            IsolationAdmissionTable::<2>::new(IsolationMode::TotalMicrovm, 1, 1).unwrap();
        let mut launch = |id, root, entry| {
            let task = runtime
                .create(
                    Priority::NORMAL,
                    UserContext::new(PhysAddr::new(root).unwrap(), entry, 0x7000_0000).unwrap(),
                )
                .unwrap();
            let spec = IsolationServiceSpec::new(
                ObjectId(id),
                ObjectId(32 + id),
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
        let driver = launch(11, 0x20_0000, 0x40_0000);
        let decoder = launch(12, 0x30_0000, 0x50_0000);
        let sender = *driver.endpoint();
        let receiver = *decoder.endpoint();
        let signal = runtime
            .capabilities_mut(sender)
            .unwrap()
            .insert(ENDPOINT, Rights::SIGNAL)
            .unwrap();
        let other = runtime
            .capabilities_mut(sender)
            .unwrap()
            .insert(OTHER, Rights::SIGNAL)
            .unwrap();
        let mut platform = CapabilitySpace::<2>::new();
        let control = platform.insert(DEVICE, Rights::CONTROL).unwrap();
        let binding = XhciRouteBinding {
            controller: crate::PciObservation {
                address: mrml_kernel::DeviceAddress::new(0, 0, 20, 0).unwrap(),
                vendor: 0x8086,
                device: 0x02ed,
                class_revision: 0x0c03_3000,
                incarnation: 1,
            },
            device_object: DEVICE,
            device_control: control,
            spec: driver.spec(),
        };
        assert!(matches!(
            KeyboardReportRoute::bind(
                &driver,
                &decoder,
                &admission,
                &platform,
                XhciRouteBinding {
                    spec: decoder.spec(),
                    ..binding
                },
                ENDPOINT,
                signal,
                53,
                &runtime,
            ),
            Err(RouteError::WrongRoute)
        ));
        let mut route = KeyboardReportRoute::bind(
            &driver, &decoder, &admission, &platform, binding, ENDPOINT, signal, 53, &runtime,
        )
        .unwrap();
        assert_eq!(route.poll(&admission, &platform, &mut runtime), Ok(None));
        route
            .forward(&admission, &platform, &mut runtime, [0; 8])
            .unwrap();
        let mut stream = BootKeyStream::new(BootKeyboard::bind(3, 1, 1, true).unwrap());
        let first = route
            .poll(&admission, &platform, &mut runtime)
            .unwrap()
            .unwrap();
        assert_eq!(stream.ingest(&first), Ok(None));

        if let Scenario::WrongEndpoint = scenario {
            // Same sender and next sequence on another valid capability;
            // neither the payload nor the sender alone distinguishes it.
            let mut endpoint = Endpoint::new(OTHER);
            let mut record = [0; 16];
            record[..8].copy_from_slice(&53u64.to_le_bytes());
            record[8..].copy_from_slice(&REPORT);
            for expected in 1..=2 {
                assert_eq!(
                    runtime.deliver_ipc(sender, receiver, &mut endpoint, other, &record, &[]),
                    Ok(expected)
                );
                if expected == 1 {
                    assert!(matches!(
                        runtime.receive_control(receiver),
                        Ok(ControlEvent::Message(_))
                    ));
                }
            }
            assert_eq!(
                route.poll(&admission, &platform, &mut runtime),
                Err(RouteError::InvalidRecord)
            );
            assert_eq!(
                route.poll(&admission, &platform, &mut runtime),
                Err(RouteError::Withdrawn)
            );
            return;
        }
        route
            .forward(&admission, &platform, &mut runtime, REPORT)
            .unwrap();
        match scenario {
            Scenario::Delivery => {
                let press = route
                    .poll(&admission, &platform, &mut runtime)
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    stream.ingest(&press),
                    Ok(Some(KeyPress {
                        usage: 4,
                        modifiers: 0
                    }))
                );
                assert_eq!(route.poll(&admission, &platform, &mut runtime), Ok(None));
                return;
            }
            Scenario::Withdraw => route.withdraw(),
            Scenario::RevokeSignal => runtime.revoke_capability(sender, signal).unwrap(),
            Scenario::RevokeDevice => platform.revoke(control).unwrap(),
            Scenario::Retire => admission.retire(driver.domain()).unwrap(),
            Scenario::Backpressure => {
                route
                    .forward(&admission, &platform, &mut runtime, [0; 8])
                    .unwrap();
                assert_eq!(
                    route.forward(&admission, &platform, &mut runtime, REPORT),
                    Err(RouteError::Runtime(TaskRuntimeError::InboxFull))
                );
            }
            Scenario::WrongEndpoint => unreachable!(),
        }
        assert!(route.poll(&admission, &platform, &mut runtime).is_err());
        assert_eq!(
            route.poll(&admission, &platform, &mut runtime),
            Err(RouteError::Withdrawn)
        );
    }

    #[test]
    fn keyboard_report_reaches_the_bound_decoder_inbox() {
        exercise(Scenario::Delivery);
    }

    #[test]
    fn stopped_revoked_or_overflowing_routes_cannot_consume_queued_reports() {
        exercise(Scenario::Withdraw);
        exercise(Scenario::RevokeSignal);
        exercise(Scenario::RevokeDevice);
        exercise(Scenario::Retire);
        exercise(Scenario::Backpressure);
    }

    #[test]
    fn rejects_same_driver_on_wrong_endpoint_even_with_matching_sequence() {
        exercise(Scenario::WrongEndpoint);
    }
}
