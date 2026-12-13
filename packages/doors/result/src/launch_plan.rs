//! Offline preparation inputs and checks against a supervisor-retained route.

use mrml_kernel::{
    ApplicationMicrovmEndpoint, IsolationAdmissionTable, IsolationApplicationSpec,
    IsolationPlacement, Rights, RoutedIsolationApplication,
};
use mrml_windows_compat::launch_layout::ApplicationLaunchLayout;

use crate::ConsoleBudget;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LaunchPlanError {
    Placement,
    Layout,
    Permissions,
    Endpoint,
    Application,
    InactiveRoute,
}

/// Value-only inputs for describing what a guest factory would need.
/// The console budget limits staged results. It carries no output grant.
#[derive(Debug, Eq, PartialEq)]
pub struct ApplicationLaunchPlan {
    spec: IsolationApplicationSpec,
    layout: ApplicationLaunchLayout,
    stdout_budget: Option<ConsoleBudget>,
}

impl ApplicationLaunchPlan {
    pub const ENTRY_PERMISSIONS: Rights = Rights::READ.union(Rights::EXECUTE);
    pub const STACK_PERMISSIONS: Rights = Rights::READ.union(Rights::WRITE);

    /// The caller supplies an inspected layout and the proposed access bits,
    /// without supplying capabilities or claiming the pages are installed.
    pub fn new(
        spec: IsolationApplicationSpec,
        layout: ApplicationLaunchLayout,
        entry_permissions: Rights,
        stack_permissions: Rights,
        stdout_budget: Option<ConsoleBudget>,
    ) -> Result<Self, LaunchPlanError> {
        if spec.placement() != IsolationPlacement::Microvm {
            return Err(LaunchPlanError::Placement);
        }
        if layout.image.start == 0
            || layout.stack.start == 0
            || !layout.image.contains(&layout.entry)
            || !layout.stack.contains(&layout.entry_stack.start)
            || layout.entry_stack.is_empty()
            || layout.entry_stack.end > layout.stack.end
            || layout.image_overlaps_stack()
        {
            return Err(LaunchPlanError::Layout);
        }
        if entry_permissions != Self::ENTRY_PERMISSIONS
            || stack_permissions != Self::STACK_PERMISSIONS
        {
            return Err(LaunchPlanError::Permissions);
        }
        Ok(Self {
            spec,
            layout,
            stdout_budget,
        })
    }

    pub const fn spec(&self) -> IsolationApplicationSpec {
        self.spec
    }

    pub const fn layout(&self) -> &ApplicationLaunchLayout {
        &self.layout
    }

    pub const fn stdout_budget(&self) -> Option<ConsoleBudget> {
        self.stdout_budget
    }

    /// Compares caller-supplied identity with the route and authoritative
    /// admission table retained by the supervisor for this preparation.
    /// Success describes the comparison at this instant.
    pub fn check_route<const N: usize>(
        &self,
        admission: &IsolationAdmissionTable<N>,
        route: &RoutedIsolationApplication<ApplicationMicrovmEndpoint>,
        endpoint: ApplicationMicrovmEndpoint,
    ) -> Result<(), LaunchPlanError> {
        if endpoint != *route.endpoint() {
            return Err(LaunchPlanError::Endpoint);
        }
        if route.spec() != self.spec || endpoint.spec() != self.spec {
            return Err(LaunchPlanError::Application);
        }
        if !route.is_live_in(admission) {
            return Err(LaunchPlanError::InactiveRoute);
        }
        Ok(())
    }
}
