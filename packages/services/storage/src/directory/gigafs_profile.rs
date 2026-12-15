use super::{GigaFsModelError, GigaFsNestedModel};
use core::ops::ControlFlow;
use crate::{DirectoryError, StorageObjectId};

/// Caller-supplied POSIX fields in the caller's identity domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GigaFsPosixProfile {
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
}

/// Borrowed metadata from a caller-owned provider. No record is interpreted
/// as a permission or validated as a native descriptor or security context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GigaFsProfileMetadata<'a> {
    pub posix: Option<GigaFsPosixProfile>,
    pub windows_acl: Option<&'a [u8]>,
    pub selinux_label: Option<&'a [u8]>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GigaFsProfileLookup<'a> {
    NoVisibleBinding,
    NoRecord,
    Found(GigaFsProfileMetadata<'a>),
}

/// Presence-only inventory row, in the position of the corresponding requested ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GigaFsProfilePresence {
    NoVisibleBinding,
    NoRecord,
    Recorded {
        posix: bool,
        windows_acl: bool,
        selinux_label: bool,
    },
}

impl<const D: usize, const N: usize> GigaFsNestedModel<D, N> {
    /// Query caller-owned metadata for a visible descendant binding. The
    /// provider runs once, after structural visibility is established, and
    /// receives exactly the requested stable ID. The view root has no binding
    /// within its own view. Invalid views propagate the namespace error.
    ///
    /// This borrow scopes the observation to the current model. The caller
    /// still owns admission, provider data and its lifetime. Neither lookup
    /// nor the returned bytes supply authorization. Work is one bounded
    /// namespace walk plus the caller's lookup, with no extra scratch.
    pub fn lookup_profile_metadata_in_view<'a>(
        &self,
        view: StorageObjectId,
        id: StorageObjectId,
        provider: impl FnOnce(StorageObjectId) -> Option<GigaFsProfileMetadata<'a>>,
    ) -> Result<GigaFsProfileLookup<'a>, GigaFsModelError> {
        if self.locate_binding_in_view(view, id)?.is_none() {
            return Ok(GigaFsProfileLookup::NoVisibleBinding);
        }
        Ok(provider(id).map_or(GigaFsProfileLookup::NoRecord, GigaFsProfileLookup::Found))
    }

    /// Inventory up to `D * N` requested IDs, preserving input order and repeats.
    /// On success only the first `targets.len()` rows are written. A short
    /// output, oversized request or invalid view leaves all rows untouched
    /// and skips the provider. An empty request still validates the view.
    ///
    /// The walk marks visibility in the caller's output before the provider
    /// runs. If traversal fails, discard the output prefix. Each visible
    /// request then invokes the provider in request order. The root itself
    /// has no binding in its own view. This returns presence flags only.
    pub fn inventory_profile_presence_in_view<'a>(
        &self,
        view: StorageObjectId,
        targets: &[StorageObjectId],
        output: &mut [GigaFsProfilePresence],
        mut provider: impl FnMut(StorageObjectId) -> Option<GigaFsProfileMetadata<'a>>,
    ) -> Result<(), GigaFsModelError> {
        if output.len() < targets.len() || targets.len() > D.saturating_mul(N) {
            return Err(DirectoryError::Capacity.into());
        }
        let _ = self.visit_subtree_until::<()>(view, 0, |_, _, _, _, _| ControlFlow::Continue(()))?;
        if targets.is_empty() {
            return Ok(());
        }

        let rows = &mut output[..targets.len()];
        rows.fill(GigaFsProfilePresence::NoVisibleBinding);
        let mut remaining = targets.len();
        let _ = self.visit_subtree_until(view, D, |_, _, _, child, _| {
            for (&id, row) in targets.iter().zip(rows.iter_mut()) {
                if id == child && *row == GigaFsProfilePresence::NoVisibleBinding {
                    *row = GigaFsProfilePresence::NoRecord;
                    remaining -= 1;
                    if remaining == 0 {
                        return ControlFlow::Break(());
                    }
                }
            }
            ControlFlow::Continue(())
        })?;

        for (&id, row) in targets.iter().zip(rows) {
            if *row == GigaFsProfilePresence::NoRecord {
                if let Some(metadata) = provider(id) {
                    *row = GigaFsProfilePresence::Recorded {
                        posix: metadata.posix.is_some(),
                        windows_acl: metadata.windows_acl.is_some(),
                        selinux_label: metadata.selinux_label.is_some(),
                    };
                }
            }
        }
        Ok(())
    }
}
