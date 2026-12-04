//! Host accounting for the disposable stopped fixture. The resource owner lends
//! its existing ledgers for this call and retains the handles used for unwind.
use super::{SettingId, StoppedStartup};
use crate::stopped_fixture::{MEMBERS, StoppedFixtureSetting, StoppedFixtureSupervisor};
use crate::service_guest_pair::StoppedServiceImage;
use crate::{
    InstalledPairBudgetSetting, ServiceGuestPairError, ServicePairCapacity,
    TotalServicePreparationBinding,
};
use core::cell::RefCell;
use mrml_package_format::ActivatedSystemRelease;

/// Both images and their reservations remain under the outer ledger loan.
/// The visitor can inspect the stopped images, but cannot detach one member.
pub(crate) struct HeldWorkloads<'a>(RefCell<Option<[StoppedServiceImage<'a>; 2]>>);

impl HeldWorkloads<'_> {
    pub(crate) fn inspect<R>(
        &self,
        visit: impl FnOnce(&[StoppedServiceImage<'_>; 2]) -> R,
    ) -> Option<R> {
        let held = self.0.borrow();
        held.as_ref().map(visit)
    }

    /// Refuse while an inspection still borrows either image. Actual ledger
    /// retirement follows the enclosing call after all scoped borrows end.
    pub(crate) fn withdraw(&self) -> bool {
        self.0
            .try_borrow_mut()
            .is_ok_and(|mut held| held.take().is_some())
    }
}

impl StoppedStartup<'_, 2, 6> {
    pub(crate) fn with_stopped_workloads<
        R,
        const P: usize,
        const O: usize,
        const M: usize,
        const C: usize,
        const B: usize,
        const V: usize,
        const CPU: usize,
    >(
        &mut self,
        selected: ActivatedSystemRelease,
        supervisor: &StoppedFixtureSupervisor<'_>,
        capacity: &mut ServicePairCapacity<'_, P, O, M, C, B, V, CPU>,
        roles: [(TotalServicePreparationBinding, &str); 2],
        staging: &mut [u8],
        visit: impl FnOnce(&HeldWorkloads<'_>) -> R,
    ) -> Result<R, ServiceGuestPairError> {
        if self.activation() != selected
            || roles.map(|(binding, _)| binding.domain()) != MEMBERS.map(|(id, _)| id)
        {
            return Err(ServiceGuestPairError::RequestMismatch);
        }
        self.control
            .stopped_fixture_recovery(&self.files, supervisor)?;
        let config = self.control.configuration().recovered().configuration();
        let budget = InstalledPairBudgetSetting(SettingId::new(5).unwrap());
        StoppedFixtureSetting(SettingId::new(6).unwrap())
            .check(config, &self.space, self.reads[1], selected)
            .map_err(ServiceGuestPairError::BudgetPolicy)?;
        let domains = budget
            .read(config, &self.space, self.reads[0], selected)
            .map_err(ServiceGuestPairError::BudgetPolicy)?;
        for (request, (expected, _)) in domains.iter().zip(MEMBERS) {
            if request.domain != expected || request.total_pages != 6 || request.vcpus != 1 {
                return Err(ServiceGuestPairError::RequestMismatch);
            }
        }
        // Runtime periods belong to the parent budget. Keep the mutable table
        // loan across reservation, the visitor and both releases.
        let usage = capacity
            .cpu
            .table
            .usage(
                capacity.cpu.budget,
                capacity.cpu.capability,
                capacity.cpu_issuer,
            )
            .map_err(ServiceGuestPairError::Cpu)?;
        if usage.runtime_period_start_micros().is_some() || usage.active_reservations() != 0 {
            return Err(ServiceGuestPairError::RequestMismatch);
        }
        self.control.with_configured_service_pair(
            budget,
            &self.space,
            self.reads[0],
            capacity,
            &self.files,
            roles,
            staging,
            |pair| {
                if !pair.matches_selection(&selected, &MEMBERS) {
                    return Err(ServiceGuestPairError::RequestMismatch);
                }
                let [ping, pong] = pair.into_members();
                let held = HeldWorkloads(RefCell::new(Some([
                    ping.into_stopped_image()
                        .map_err(ServiceGuestPairError::Ram)?,
                    pong.into_stopped_image()
                        .map_err(ServiceGuestPairError::Ram)?,
                ])));
                Ok(visit(&held))
            },
        )?
    }
}
