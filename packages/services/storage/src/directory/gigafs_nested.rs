use super::{
    DirectoryError, DirectoryState, GigaFsModelError, GigaFsPageCursor, StorageObjectAllocator,
};
use crate::{DirectoryEntry, StorageName, StorageObjectId, StorageObjectKind, VolumeId};
use core::ops::ControlFlow;

/// One directory's identity, current binding, and depth-inventory result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GigaFsLocatedInventory {
    pub directory: StorageObjectId,
    /// The volume root has no parent binding.
    pub binding: Option<(StorageObjectId, StorageName)>,
    pub inventory: GigaFsInventory,
}

/// Counts of child bindings at one relative depth in the synthetic namespace.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GigaFsDepthCounts {
    pub directories: usize,
    pub files: usize,
}

/// Immediate bindings and unused entry slots in one synthetic directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GigaFsChildSummary {
    pub directories: usize,
    pub files: usize,
    pub remaining_slots: usize,
}

/// Depth rows written, or required when the output is too short.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GigaFsInventory {
    Written(usize),
    Needed(usize),
}

/// A synthetic volume with D directory slots (including root) and N entries per directory.
/// Supply a distinct volume ID for each model lifetime.
pub struct GigaFsNestedModel<const D: usize, const N: usize> {
    root: StorageObjectId,
    directories: [Option<DirectoryState<N>>; D],
    allocator: StorageObjectAllocator,
}

impl<const D: usize, const N: usize> GigaFsNestedModel<D, N> {
    pub fn new(volume: VolumeId) -> Result<Self, GigaFsModelError> {
        let root = StorageObjectId::new(volume, 1).map_err(|_| DirectoryError::InvalidState)?;
        let mut directories = core::array::from_fn(|_| None);
        *directories.first_mut().ok_or(DirectoryError::Capacity)? =
            Some(DirectoryState::new(root, 1, &[])?);
        Ok(Self {
            root,
            directories,
            allocator: StorageObjectAllocator::new(volume, 2)?,
        })
    }

    pub const fn root(&self) -> StorageObjectId {
        self.root
    }

    /// Counts vacant directory records across the synthetic model.
    /// The root occupies a slot. Files occupy only a parent entry.
    /// This count covers one capacity limit and does not predict creation success.
    pub fn remaining_directory_slots(&self) -> usize {
        self.directories.iter().filter(|slot| slot.is_none()).count()
    }

    pub fn lookup(
        &self,
        parent: StorageObjectId,
        name: StorageName,
    ) -> Result<StorageObjectId, GigaFsModelError> {
        Ok(self.entry(parent, name)?.object())
    }

    /// Reads the native name, kind and stable ID under an explicit parent.
    /// An expected ID binds the read to that exact child.
    pub fn inspect(
        &self,
        parent: StorageObjectId,
        name: StorageName,
        expected: Option<StorageObjectId>,
    ) -> Result<(StorageName, StorageObjectKind, StorageObjectId), GigaFsModelError> {
        let entry = self.entry(parent, name)?;
        if expected.is_some_and(|id| id != entry.object()) {
            return Err(GigaFsModelError::StaleObject);
        }
        Ok((entry.name(), entry.kind(), entry.object()))
    }

    /// Reads a live child's current native name and kind within the explicit parent.
    /// Probes at most D directory slots and N child entries with constant scratch.
    pub fn inspect_by_id(
        &self,
        parent: StorageObjectId,
        child: StorageObjectId,
    ) -> Result<(StorageName, StorageObjectKind), GigaFsModelError> {
        let directory = self.directory(parent)?;
        if child.volume() != parent.volume() {
            return Err(DirectoryError::WrongVolume.into());
        }
        for index in 0..directory.len() {
            let entry = directory.entry(index).ok_or(DirectoryError::InvalidState)?;
            if entry.object() == child {
                return Ok((entry.name(), entry.kind()));
            }
        }
        Err(DirectoryError::NotFound.into())
    }

    /// Finds the current parent, native name and kind for a stable object ID.
    /// The root has no binding and returns None. A missing local ID returns
    /// NotFound. This synthetic read visits at most D directory slots and
    /// D times N entry slots, using constant scratch.
    pub fn locate_binding(
        &self,
        object: StorageObjectId,
    ) -> Result<Option<(StorageObjectId, StorageName, StorageObjectKind)>, GigaFsModelError> {
        if object.volume() != self.root.volume() {
            return Err(DirectoryError::WrongVolume.into());
        }
        if object == self.root {
            return Ok(None);
        }
        for parent in self.directories.iter().flatten() {
            if let Some(entry) = parent.entries[..parent.len()]
                .iter()
                .flatten()
                .find(|entry| entry.object() == object)
            {
                return Ok(Some((parent.object(), entry.name(), entry.kind())));
            }
        }
        Err(DirectoryError::NotFound.into())
    }

    /// Looks up a stable binding among descendants of the supplied view root.
    /// Absent and out-of-view IDs, including the view root itself, yield None.
    /// An invalid view root is refused by the subtree visitor. The caller
    /// supplies a root it has already selected under its existing policy.
    ///
    /// Stops at the first matching ID. Uses the subtree visitor's D queued
    /// directory IDs/depths and N entry references, with one lookup, scan and
    /// sort per expanded parent. No entries outside the view are expanded.
    pub fn locate_binding_in_view(
        &self,
        view: StorageObjectId,
        object: StorageObjectId,
    ) -> Result<Option<(StorageObjectId, StorageName, StorageObjectKind)>, GigaFsModelError> {
        let found = self.visit_subtree_until(view, D, |_, parent, name, child, kind| {
            if child == object {
                ControlFlow::Break((parent, name, kind))
            } else {
                ControlFlow::Continue(())
            }
        })?;
        Ok(found.break_value())
    }

    /// Looks up a bounded set of stable IDs in the caller's selected subtree.
    ///
    /// Output must have exactly one slot per target, up to D times N targets.
    /// Results follow request order, including repeated IDs. Absent IDs and
    /// the selected root itself yield None. Shape and root errors leave output
    /// untouched. The supplied root identifies a view the caller has selected.
    ///
    /// Uses one subtree walk with its D queue slots and N ordering references.
    /// Each emitted binding compares against at most targets.len() IDs, with
    /// constant extra scratch beyond caller output. Stops when all slots match.
    pub fn locate_bindings_in_view(
        &self,
        view: StorageObjectId,
        targets: &[StorageObjectId],
        output: &mut [Option<(StorageObjectId, StorageName, StorageObjectKind)>],
    ) -> Result<(), GigaFsModelError> {
        if targets.len() != output.len() || targets.len() > D.saturating_mul(N) {
            return Err(DirectoryError::Capacity.into());
        }
        self.directory(view)?;
        if targets.is_empty() {
            return Ok(());
        }

        output.fill(None);
        let mut remaining = targets.len();
        let _ = self.visit_subtree_until(view, D, |_, parent, name, child, kind| {
            for (&target, slot) in targets.iter().zip(output.iter_mut()) {
                if target == child && slot.is_none() {
                    *slot = Some((parent, name, kind));
                    remaining -= 1;
                    if remaining == 0 {
                        return ControlFlow::Break(());
                    }
                }
            }
            ControlFlow::Continue(())
        })?;
        Ok(())
    }

    fn entry(
        &self,
        parent: StorageObjectId,
        name: StorageName,
    ) -> Result<DirectoryEntry, DirectoryError> {
        let directory = self.directory(parent)?;
        let index = directory.find_name(name).ok_or(DirectoryError::NotFound)?;
        directory.entry(index).ok_or(DirectoryError::InvalidState)
    }

    /// Resolves at most D exact native components from an explicit directory.
    pub fn resolve(
        &self,
        parent: StorageObjectId,
        components: &[StorageName],
    ) -> Result<StorageObjectId, GigaFsModelError> {
        self.resolve_typed(parent, components).map(|(id, _)| id)
    }

    /// Resolves a bounded component sequence to the final object's ID and kind.
    /// An empty sequence returns the starting directory. Components use exact
    /// native name equality. Only a directory can supply another component.
    pub fn resolve_typed(
        &self,
        parent: StorageObjectId,
        components: &[StorageName],
    ) -> Result<(StorageObjectId, StorageObjectKind), GigaFsModelError> {
        if components.len() > D {
            return Err(DirectoryError::Capacity.into());
        }
        self.directory(parent)?;
        components.iter().try_fold(
            (parent, StorageObjectKind::Directory),
            |(parent, _), &name| {
                let entry = self.entry(parent, name)?;
                Ok((entry.object(), entry.kind()))
            },
        )
    }

    /// Lists this parent's live children in bytewise UTF-8 order.
    /// A short output buffer is refused before writing.
    pub fn enumerate(
        &self,
        parent: StorageObjectId,
        output: &mut [(StorageName, StorageObjectId)],
    ) -> Result<usize, GigaFsModelError> {
        self.directory(parent)?.enumerate_live(output)
    }

    /// Lists one page of this parent's live children.
    /// Continuations are bound to the exact parent and its generation.
    pub fn enumerate_page(
        &self,
        parent: StorageObjectId,
        cursor: Option<GigaFsPageCursor>,
        output: &mut [(StorageName, StorageObjectId)],
    ) -> Result<(usize, Option<GigaFsPageCursor>), GigaFsModelError> {
        self.directory(parent)?.enumerate_live_page(cursor, output)
    }

    /// Lists native name, stable ID and kind with the same prefix and capacity
    /// contract as [Self::enumerate].
    pub fn enumerate_typed(
        &self,
        parent: StorageObjectId,
        output: &mut [(StorageName, StorageObjectId, StorageObjectKind)],
    ) -> Result<usize, GigaFsModelError> {
        self.directory(parent)?.enumerate_live_as(
            output,
            |entry| (entry.name(), entry.object(), entry.kind()),
            |row| row.0,
        )
    }

    /// Lists a typed page using the same continuations as [Self::enumerate_page].
    pub fn enumerate_page_typed(
        &self,
        parent: StorageObjectId,
        cursor: Option<GigaFsPageCursor>,
        output: &mut [(StorageName, StorageObjectId, StorageObjectKind)],
    ) -> Result<(usize, Option<GigaFsPageCursor>), GigaFsModelError> {
        self.directory(parent)?.enumerate_live_page_as(cursor, output, |entry| {
            (entry.name(), entry.object(), entry.kind())
        })
    }

    /// Visits the live immediate children in exact UTF-8 name order.
    ///
    /// The visitor runs synchronously under this immutable model borrow.
    /// A valid empty parent makes no calls. Parent validation precedes visits.
    /// Uses N reference slots, scans each occupied entry position once and
    /// sorts the live references once before calling the visitor.
    pub fn visit_children(
        &self,
        parent: StorageObjectId,
        mut visit: impl FnMut(StorageName, StorageObjectId, StorageObjectKind),
    ) -> Result<(), GigaFsModelError> {
        self.visit_children_until(parent, |name, id, kind| {
            visit(name, id, kind);
            ControlFlow::<()>::Continue(())
        })
        .map(|_| ())
    }

    /// Visits the parent's children in exact UTF-8 name order until the
    /// callback returns a break value. Completion, including an empty
    /// directory, returns Continue. The immutable borrow lasts through the
    /// callbacks, and the entire live prefix is scanned and sorted first.
    pub fn visit_children_until<B>(
        &self,
        parent: StorageObjectId,
        visit: impl FnMut(StorageName, StorageObjectId, StorageObjectKind) -> ControlFlow<B>,
    ) -> Result<ControlFlow<B>, GigaFsModelError> {
        self.visit_children_with_probe(parent, visit, || {})
    }

    fn visit_children_with_probe<B>(
        &self,
        parent: StorageObjectId,
        mut visit: impl FnMut(StorageName, StorageObjectId, StorageObjectKind) -> ControlFlow<B>,
        probe: impl FnMut(),
    ) -> Result<ControlFlow<B>, GigaFsModelError> {
        let directory = self.directory(parent)?;
        let mut entries = [None; N];
        let count = directory.collect_page_candidates(None, &mut entries, probe);
        for entry in entries[..count].iter().flatten() {
            if let ControlFlow::Break(value) = visit(entry.name(), entry.object(), entry.kind()) {
                return Ok(ControlFlow::Break(value));
            }
        }
        Ok(ControlFlow::Continue(()))
    }

    /// Visits bindings below an explicit directory under one immutable borrow.
    ///
    /// Direct children have depth one. Visits are breadth-first: parents at
    /// the same depth are expanded in discovery order and siblings in exact
    /// UTF-8 byte order. The starting directory itself is excluded. A zero
    /// bound validates the directory without visiting rows. Bounds above D
    /// are refused before lookup. A break ends traversal immediately.
    ///
    /// Uses D queued directory IDs/depths and N entry references as scratch.
    /// Each expanded directory is looked up, scanned and sorted once.
    pub fn visit_subtree_until<B>(
        &self,
        start: StorageObjectId,
        max_depth: usize,
        mut visit: impl FnMut(
            usize,
            StorageObjectId,
            StorageName,
            StorageObjectId,
            StorageObjectKind,
        ) -> ControlFlow<B>,
    ) -> Result<ControlFlow<B>, GigaFsModelError> {
        if max_depth > D {
            return Err(DirectoryError::Capacity.into());
        }
        if max_depth == 0 {
            self.directory(start)?;
            return Ok(ControlFlow::Continue(()));
        }

        // A live directory has one binding, and the model forbids cycles.
        // The queue therefore holds at most one record per directory slot.
        let mut pending = [(start, 1); D];
        let mut head = 0;
        let mut tail = 1;
        while head < tail {
            let (parent, depth) = pending[head];
            head += 1;
            let result = self.visit_children_until(parent, |name, child, kind| {
                if let ControlFlow::Break(value) = visit(depth, parent, name, child, kind) {
                    return ControlFlow::Break(Ok(value));
                }
                if kind == StorageObjectKind::Directory && depth < max_depth {
                    let Some(slot) = pending.get_mut(tail) else {
                        return ControlFlow::Break(Err(DirectoryError::InvalidState));
                    };
                    *slot = (child, depth + 1);
                    tail += 1;
                }
                ControlFlow::Continue(())
            })?;
            if let ControlFlow::Break(outcome) = result {
                return outcome.map(ControlFlow::Break).map_err(Into::into);
            }
        }
        Ok(ControlFlow::Continue(()))
    }

    /// Writes the first case-sensitive native-name matches in subtree visit order.
    /// Each row contains parent ID, child ID, and kind. The unwritten suffix
    /// is preserved. An empty output returns zero without validating the root.
    pub fn find_name_matches(
        &self,
        view: StorageObjectId,
        max_depth: usize,
        wanted: StorageName,
        output: &mut [Option<(StorageObjectId, StorageObjectId, StorageObjectKind)>],
    ) -> Result<usize, GigaFsModelError> {
        self.scan_name_matches(view, max_depth, wanted, None, output, false)
            .map(|(written, _)| written)
    }

    /// Writes exact native-name and optional kind matches in subtree visit order.
    /// Returns the number written and whether an additional match exists. The
    /// unwritten suffix is preserved. An empty output checks existence.
    /// Depth and root validation follow [Self::visit_subtree_until]. The caller
    /// supplies a root from its existing view. This read grants no access rights.
    pub fn find_name_matches_with_completion(
        &self,
        view: StorageObjectId,
        max_depth: usize,
        wanted: StorageName,
        kind_filter: Option<StorageObjectKind>,
        output: &mut [Option<(StorageObjectId, StorageObjectId, StorageObjectKind)>],
    ) -> Result<(usize, bool), GigaFsModelError> {
        self.scan_name_matches(view, max_depth, wanted, kind_filter, output, true)
    }

    fn scan_name_matches(
        &self,
        view: StorageObjectId,
        max_depth: usize,
        wanted: StorageName,
        kind_filter: Option<StorageObjectKind>,
        output: &mut [Option<(StorageObjectId, StorageObjectId, StorageObjectKind)>],
        check_for_more: bool,
    ) -> Result<(usize, bool), GigaFsModelError> {
        if output.is_empty() && !check_for_more {
            return Ok((0, false));
        }

        let mut written = 0;
        let completion = self.visit_subtree_until(view, max_depth, |_, parent, name, child, kind| {
            if name != wanted || kind_filter.is_some_and(|required| kind != required) {
                return ControlFlow::Continue(());
            }
            let Some(slot) = output.get_mut(written) else {
                return ControlFlow::Break(true);
            };
            *slot = Some((parent, child, kind));
            written += 1;
            if written == output.len() && !check_for_more {
                return ControlFlow::Break(false);
            }
            ControlFlow::Continue(())
        })?;
        Ok((written, completion == ControlFlow::Break(true)))
    }

    /// Writes the current directory bindings from ancestor (excluded) to target
    /// (included). Equal live IDs produce an empty path. A live non-ancestor
    /// returns NotFound. Errors and the unused output tail leave output intact.
    pub fn ancestry_path(
        &self,
        ancestor: StorageObjectId,
        target: StorageObjectId,
        output: &mut [(StorageName, StorageObjectId)],
    ) -> Result<usize, GigaFsModelError> {
        self.directory(ancestor)?;
        self.directory(target)?;
        if ancestor == target {
            return Ok(0);
        }

        let mut edges = [(self.root, self.root, None); D];
        let count = self.collect_directory_edges(
            &mut edges,
            |parent, entry| (entry.object(), parent, Some(entry)),
            |_| {},
        )?;
        let edges = &mut edges[..count];
        edges.sort_unstable_by_key(|edge| edge.0);

        let mut path = [None; D];
        let mut current = target;
        for (depth, step) in path.iter_mut().enumerate() {
            if current == self.root {
                return Err(DirectoryError::NotFound.into());
            }
            let index = edges
                .binary_search_by_key(&current, |edge| edge.0)
                .map_err(|_| DirectoryError::InvalidState)?;
            let (_, parent, entry) = edges[index];
            *step = Some(entry.ok_or(DirectoryError::InvalidState)?);
            current = parent;
            if current == ancestor {
                let count = depth + 1;
                let output = output.get_mut(..count).ok_or(DirectoryError::Capacity)?;
                for (slot, entry) in output.iter_mut().zip(path[..count].iter().rev().flatten()) {
                    *slot = (entry.name(), entry.object());
                }
                return Ok(count);
            }
        }
        Err(DirectoryError::InvalidState.into())
    }

    /// Counts direct children and unused entry slots under a live parent.
    /// Uses constant scratch and probes at most D directory slots and N entries.
    pub fn child_summary(
        &self,
        parent: StorageObjectId,
    ) -> Result<GigaFsChildSummary, GigaFsModelError> {
        let directory = self.directory(parent)?;
        let mut summary = GigaFsChildSummary {
            directories: 0,
            files: 0,
            remaining_slots: N - directory.len(),
        };
        for index in 0..directory.len() {
            let entry = directory.entry(index).ok_or(DirectoryError::InvalidState)?;
            match entry.kind() {
                StorageObjectKind::Directory => summary.directories += 1,
                StorageObjectKind::File => summary.files += 1,
                StorageObjectKind::Volume => return Err(DirectoryError::InvalidState.into()),
            }
        }
        Ok(summary)
    }

    /// Read inventory and current binding together under one immutable model borrow.
    /// Retry a Needed result with the same directory ID. After a mutation,
    /// each retry observes the current binding and recomputes the depth rows.
    /// Refusals and short output leave the supplied rows untouched.
    pub fn inventory_with_binding(
        &self,
        directory: StorageObjectId,
        output: &mut [GigaFsDepthCounts],
    ) -> Result<GigaFsLocatedInventory, GigaFsModelError> {
        self.inventory_with_binding_and_budget(directory, D, output)
    }

    /// Reports the current directory binding and inventory under one model borrow.
    /// The budget counts directory expansions, including the selected directory.
    /// Binding lookup is separately bounded by the model's directory and entry
    /// capacities. Exhaustion is an error; Needed reports only output capacity.
    pub fn inventory_with_binding_and_budget(
        &self,
        directory: StorageObjectId,
        max_directories: usize,
        output: &mut [GigaFsDepthCounts],
    ) -> Result<GigaFsLocatedInventory, GigaFsModelError> {
        self.directory_index(directory)?;
        let binding = self.locate_binding(directory)?.map(|(parent, name, _)| (parent, name));
        let inventory = self.inventory_with_budget(directory, max_directories, output)?;
        Ok(GigaFsLocatedInventory { directory, binding, inventory })
    }

    /// Counts descendant bindings by depth, starting at one for direct children.
    /// The selected directory itself is excluded. A short buffer reports the
    /// required depth rows. Neither a short buffer nor an error changes output.
    /// At most D rows are needed. The unused tail of the output is preserved.
    pub fn inventory(
        &self,
        directory: StorageObjectId,
        output: &mut [GigaFsDepthCounts],
    ) -> Result<GigaFsInventory, GigaFsModelError> {
        self.inventory_with_budget(directory, D, output)
    }

    /// Counts depth rows with a limit on directory expansions, including the
    /// starting directory. Each expansion scans at most N entry slots; child
    /// directory lookup still checks at most D slots. The budget is independent
    /// of output length and does not include initial directory validation.
    ///
    /// Exhaustion returns InventoryBudgetExceeded before writing any rows.
    /// Needed is reported only after the walk completes.
    pub fn inventory_with_budget(
        &self,
        directory: StorageObjectId,
        max_directories: usize,
        output: &mut [GigaFsDepthCounts],
    ) -> Result<GigaFsInventory, GigaFsModelError> {
        let start = self.directory_index(directory)?;
        let mut queue = [0; D];
        let mut counts = [GigaFsDepthCounts::default(); D];
        let mut visited = [false; D];
        queue[0] = start;
        visited[start] = true;
        let (mut scanned, mut queued, mut depth) = (0, 1, 0);
        let mut needed = 0;
        while scanned < queued {
            let level_end = queued;
            while scanned < level_end {
                if scanned == max_directories {
                    return Err(GigaFsModelError::InventoryBudgetExceeded);
                }
                let parent = self.directories[queue[scanned]]
                    .as_ref()
                    .ok_or(DirectoryError::InvalidState)?;
                scanned += 1;
                for entry in parent.entries.iter().flatten() {
                    let row = counts.get_mut(depth).ok_or(DirectoryError::InvalidState)?;
                    match entry.kind() {
                        StorageObjectKind::Directory => {
                            let child = self.directory_index(entry.object())?;
                            if visited[child] {
                                return Err(DirectoryError::InvalidState.into());
                            }
                            *queue.get_mut(queued).ok_or(DirectoryError::InvalidState)? = child;
                            visited[child] = true;
                            queued += 1;
                            row.directories += 1;
                        }
                        StorageObjectKind::File => row.files += 1,
                        _ => return Err(DirectoryError::InvalidState.into()),
                    }
                    needed = depth + 1;
                }
            }
            depth += 1;
        }
        let Some(prefix) = output.get_mut(..needed) else {
            return Ok(GigaFsInventory::Needed(needed));
        };
        prefix.copy_from_slice(&counts[..needed]);
        Ok(GigaFsInventory::Written(needed))
    }

    pub fn create(
        &mut self,
        parent: StorageObjectId,
        name: StorageName,
        kind: StorageObjectKind,
    ) -> Result<StorageObjectId, GigaFsModelError> {
        let parent_index = self.directory_index(parent)?;
        let directory = self.directories[parent_index]
            .as_ref()
            .expect("live parent");
        let object = self.allocator.peek()?;
        let slot = directory.preflight_insert(name, object)?;
        directory.next_generation()?;
        let child = match kind {
            StorageObjectKind::File => None,
            StorageObjectKind::Directory => {
                let index = self
                    .directories
                    .iter()
                    .position(Option::is_none)
                    .ok_or(DirectoryError::Capacity)?;
                Some((index, DirectoryState::new(object, 1, &[])?))
            }
            StorageObjectKind::Volume => return Err(DirectoryError::InvalidKind.into()),
        };
        let entry =
            DirectoryEntry::new(name, object, kind, 1).map_err(|_| DirectoryError::InvalidState)?;
        self.allocator.consume()?;
        self.directories[parent_index]
            .as_mut()
            .expect("live parent")
            .insert_preflighted(slot, entry);
        if let Some((index, directory)) = child {
            self.directories[index] = Some(directory);
        }
        Ok(object)
    }

    pub fn rename(
        &mut self,
        parent: StorageObjectId,
        old_name: StorageName,
        expected: StorageObjectId,
        new_name: StorageName,
    ) -> Result<(), GigaFsModelError> {
        let index = self.directory_index(parent)?;
        if expected.volume() != self.root.volume() {
            return Err(DirectoryError::WrongVolume.into());
        }
        let directory = self.directories[index].as_mut().expect("live parent");
        let slot = directory
            .find_name(old_name)
            .ok_or(DirectoryError::NotFound)?;
        if directory.entry(slot).map(DirectoryEntry::object) != Some(expected) {
            return Err(GigaFsModelError::StaleObject);
        }
        directory.rename_at(slot, new_name)?;
        Ok(())
    }

    /// Removes only the exact binding of an empty synthetic file.
    pub fn remove_empty_file(
        &mut self,
        parent: StorageObjectId,
        name: StorageName,
        expected: StorageObjectId,
    ) -> Result<(), GigaFsModelError> {
        let index = self.directory_index(parent)?;
        if expected.volume() != self.root.volume() {
            return Err(DirectoryError::WrongVolume.into());
        }
        let directory = self.directories[index].as_mut().expect("live parent");
        let slot = directory.find_name(name).ok_or(DirectoryError::NotFound)?;
        let entry = directory.entry(slot).ok_or(DirectoryError::InvalidState)?;
        if entry.object() != expected {
            return Err(GigaFsModelError::StaleObject);
        }
        if entry.kind() != StorageObjectKind::File {
            return Err(DirectoryError::InvalidKind.into());
        }
        directory.remove_and_advance(slot)?;
        Ok(())
    }

    /// Moves one empty synthetic file binding between distinct parents.
    /// Both parents are preflighted before the source binding is removed.
    pub fn move_empty_file(
        &mut self,
        source_parent: StorageObjectId,
        old_name: StorageName,
        expected: StorageObjectId,
        destination_parent: StorageObjectId,
        new_name: StorageName,
    ) -> Result<(), GigaFsModelError> {
        self.move_binding(
            (source_parent, old_name),
            expected,
            (destination_parent, new_name),
            StorageObjectKind::File,
        )
    }

    /// Moves a synthetic directory binding while retaining its subtree.
    pub fn move_directory(
        &mut self,
        source_parent: StorageObjectId,
        old_name: StorageName,
        expected: StorageObjectId,
        destination_parent: StorageObjectId,
        new_name: StorageName,
    ) -> Result<(), GigaFsModelError> {
        self.move_binding(
            (source_parent, old_name),
            expected,
            (destination_parent, new_name),
            StorageObjectKind::Directory,
        )
    }

    fn move_binding(
        &mut self,
        (source_parent, old_name): (StorageObjectId, StorageName),
        expected: StorageObjectId,
        (destination_parent, new_name): (StorageObjectId, StorageName),
        kind: StorageObjectKind,
    ) -> Result<(), GigaFsModelError> {
        let source_index = self.directory_index(source_parent)?;
        let destination_index = self.directory_index(destination_parent)?;
        if source_index == destination_index {
            return Err(DirectoryError::SameDirectory.into());
        }
        if expected.volume() != self.root.volume() {
            return Err(DirectoryError::WrongVolume.into());
        }
        if expected == self.root {
            return Err(DirectoryError::InvalidKind.into());
        }
        let source = self.directories[source_index]
            .as_ref()
            .ok_or(DirectoryError::InvalidState)?;
        let destination = self.directories[destination_index]
            .as_ref()
            .ok_or(DirectoryError::InvalidState)?;
        let index = source.find_name(old_name).ok_or(DirectoryError::NotFound)?;
        let old = source.entry(index).ok_or(DirectoryError::InvalidState)?;
        if old.object() != expected {
            return Err(GigaFsModelError::StaleObject);
        }
        if old.kind() != kind {
            return Err(DirectoryError::InvalidKind.into());
        }
        if kind == StorageObjectKind::Directory {
            self.directory(expected)?;
            self.check_move_ancestry(expected, destination_parent)?;
        }
        let slot = destination.preflight_insert(new_name, expected)?;
        source.next_generation()?;
        destination.next_generation()?;
        let entry = DirectoryEntry::new(new_name, expected, kind, old.metadata_generation())
            .map_err(|_| DirectoryError::InvalidState)?;
        let [source, destination] = self
            .directories
            .get_disjoint_mut([source_index, destination_index])
            .map_err(|_| DirectoryError::InvalidState)?;
        let source = source.as_mut().ok_or(DirectoryError::InvalidState)?;
        let destination = destination.as_mut().ok_or(DirectoryError::InvalidState)?;

        source.remove_and_advance(index)?;
        destination.insert_preflighted(slot, entry);
        Ok(())
    }

    fn check_move_ancestry(
        &self,
        moved: StorageObjectId,
        destination: StorageObjectId,
    ) -> Result<(), DirectoryError> {
        self.scan_move_ancestry(moved, destination, |_| {})
    }

    fn scan_move_ancestry(
        &self,
        moved: StorageObjectId,
        mut ancestor: StorageObjectId,
        visit: impl FnMut(bool),
    ) -> Result<(), DirectoryError> {
        if ancestor == moved {
            return Err(DirectoryError::InvalidState);
        }
        if ancestor == self.root {
            return Ok(());
        }

        let mut edges = [(self.root, self.root); D];
        let count = self.collect_directory_edges(
            &mut edges,
            |parent, entry| (entry.object(), parent),
            visit,
        )?;
        let edges = &mut edges[..count];
        edges.sort_unstable_by_key(|&(child, _)| child);
        for _ in 0..D {
            let index = edges
                .binary_search_by_key(&ancestor, |&(child, _)| child)
                .map_err(|_| DirectoryError::InvalidState)?;
            ancestor = edges[index].1;
            if ancestor == moved {
                return Err(DirectoryError::InvalidState);
            }
            if ancestor == self.root {
                return Ok(());
            }
        }
        Err(DirectoryError::InvalidState)
    }

    // Callers supply their own scratch and keep only the fields they need.
    fn collect_directory_edges<'a, T>(
        &'a self,
        edges: &mut [T; D],
        project: impl Fn(StorageObjectId, &'a DirectoryEntry) -> T,
        mut visit: impl FnMut(bool),
    ) -> Result<usize, DirectoryError> {
        let mut count = 0;
        for slot in &self.directories {
            visit(false);
            if let Some(parent) = slot {
                for entry in parent.entries.iter().flatten() {
                    visit(true);
                    if entry.kind() == StorageObjectKind::Directory {
                        *edges.get_mut(count).ok_or(DirectoryError::InvalidState)? =
                            project(parent.object(), entry);
                        count += 1;
                    }
                }
            }
        }
        Ok(count)
    }

    /// Retires an empty synthetic directory and releases its directory slot.
    /// The stable ID remains retired for the life of the model.
    pub fn retire_empty_directory(
        &mut self,
        parent: StorageObjectId,
        name: StorageName,
        expected: StorageObjectId,
    ) -> Result<(), GigaFsModelError> {
        let parent_index = self.directory_index(parent)?;
        if expected.volume() != self.root.volume() {
            return Err(DirectoryError::WrongVolume.into());
        }
        if expected == self.root || expected == parent {
            return Err(DirectoryError::InvalidKind.into());
        }
        let directory = self.directories[parent_index]
            .as_ref()
            .ok_or(DirectoryError::InvalidState)?;
        let slot = directory.find_name(name).ok_or(DirectoryError::NotFound)?;
        let entry = directory.entry(slot).ok_or(DirectoryError::InvalidState)?;
        if entry.object() != expected {
            return Err(GigaFsModelError::StaleObject);
        }
        if entry.kind() != StorageObjectKind::Directory {
            return Err(DirectoryError::InvalidKind.into());
        }
        let child_index = self.directory_index(expected)?;
        let [parent, child] = self
            .directories
            .get_disjoint_mut([parent_index, child_index])
            .map_err(|_| DirectoryError::InvalidState)?;
        if !child
            .as_ref()
            .ok_or(DirectoryError::InvalidState)?
            .is_empty()
        {
            return Err(DirectoryError::InvalidState.into());
        }
        let parent = parent.as_mut().ok_or(DirectoryError::InvalidState)?;
        parent.remove_and_advance(slot)?;
        *child = None;
        Ok(())
    }

    fn directory(&self, object: StorageObjectId) -> Result<&DirectoryState<N>, DirectoryError> {
        let index = self.directory_index(object)?;
        Ok(self.directories[index].as_ref().expect("live directory"))
    }

    fn directory_index(&self, object: StorageObjectId) -> Result<usize, DirectoryError> {
        if object.volume() != self.root.volume() {
            return Err(DirectoryError::WrongVolume);
        }
        self.directories
            .iter()
            .position(|slot| {
                slot.as_ref()
                    .is_some_and(|directory| directory.object() == object)
            })
            .ok_or(DirectoryError::WrongDirectory)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(value: &str) -> StorageName {
        StorageName::new(value).unwrap()
    }

    #[test]
    fn reverse_inspection_tracks_live_bindings_without_advancing_the_cursor() {
        let mut model = GigaFsNestedModel::<3, 2>::new(volume()).unwrap();
        let root = model.root();
        let parent = model
            .create(root, name("parent"), StorageObjectKind::Directory)
            .unwrap();
        let file = model
            .create(parent, name("old"), StorageObjectKind::File)
            .unwrap();
        let retired = model
            .create(parent, name("child"), StorageObjectKind::Directory)
            .unwrap();
        let slot = model.directory_index(retired).unwrap();
        assert_eq!(
            model.inspect_by_id(parent, file),
            Ok((name("old"), StorageObjectKind::File))
        );
        model.rename(parent, name("old"), file, name("New")).unwrap();
        model
            .retire_empty_directory(parent, name("child"), retired)
            .unwrap();
        let replacement = model
            .create(parent, name("child"), StorageObjectKind::Directory)
            .unwrap();
        assert_eq!(model.directory_index(replacement), Ok(slot));
        assert_ne!(replacement, retired);

        let mut page = [(name("unused"), root)];
        let (1, Some(cursor)) = model.enumerate_page(parent, None, &mut page).unwrap() else {
            panic!("expected a continuation");
        };
        assert_eq!(page, [(name("New"), file)]);
        assert_eq!(
            model.inspect_by_id(parent, file),
            Ok((name("New"), StorageObjectKind::File))
        );
        assert_eq!(
            model.inspect_by_id(parent, replacement),
            Ok((name("child"), StorageObjectKind::Directory))
        );
        for (directory, child) in [(parent, retired), (root, file), (root, root)] {
            assert_eq!(
                model.inspect_by_id(directory, child),
                Err(DirectoryError::NotFound.into())
            );
        }
        assert_eq!(
            model.inspect_by_id(retired, replacement),
            Err(DirectoryError::WrongDirectory.into())
        );
        assert_eq!(
            model.enumerate_page(parent, Some(cursor), &mut page),
            Ok((1, None))
        );
        assert_eq!(page, [(name("child"), replacement)]);
    }

    #[test]
    fn reverse_inspection_rejects_foreign_child_and_parent() {
        let mut local = GigaFsNestedModel::<1, 1>::new(volume()).unwrap();
        let mut foreign = GigaFsNestedModel::<1, 1>::new(VolumeId::new([8; 16]).unwrap()).unwrap();
        let local_child = local
            .create(local.root(), name("local"), StorageObjectKind::File)
            .unwrap();
        let foreign_child = foreign
            .create(foreign.root(), name("foreign"), StorageObjectKind::File)
            .unwrap();
        for (parent, child) in [(local.root(), foreign_child), (foreign.root(), local_child)] {
            assert_eq!(
                local.inspect_by_id(parent, child),
                Err(DirectoryError::WrongVolume.into())
            );
        }
    }

    #[test]
    fn typed_listings_share_order_cursor_and_buffer_contracts() {
        let mut model = GigaFsNestedModel::<2, 3>::new(volume()).unwrap();
        let root = model.root();
        let directory = model
            .create(root, name("\u{e9}"), StorageObjectKind::Directory)
            .unwrap();
        let file = model.create(root, name("Z"), StorageObjectKind::File).unwrap();
        let sentinel = (name("unused"), root, StorageObjectKind::Directory);
        let mut rows = [sentinel; 3];
        assert_eq!(
            model.enumerate_typed(root, &mut rows[..1]),
            Err(DirectoryError::Capacity.into())
        );
        assert_eq!(rows, [sentinel; 3]);
        assert_eq!(model.enumerate_typed(root, &mut rows), Ok(2));
        let expected = [
            (name("Z"), file, StorageObjectKind::File),
            (name("\u{e9}"), directory, StorageObjectKind::Directory),
            sentinel,
        ];
        assert_eq!(rows, expected);

        rows.fill(sentinel);
        let (1, Some(cursor)) = model.enumerate_page_typed(root, None, &mut rows[..1]).unwrap()
        else {
            panic!("expected a continuation");
        };
        assert_eq!(rows, [expected[0], sentinel, sentinel]);
        assert_eq!(
            model.enumerate_page_typed(root, Some(cursor), &mut rows[1..]),
            Ok((1, None))
        );
        assert_eq!(rows, expected);
        let mut untyped = [(name("unused"), root); 1];
        assert_eq!(model.enumerate_page(root, None, &mut untyped), Ok((1, Some(cursor))));
        assert_eq!(untyped, [(name("Z"), file)]);

        model.rename(root, name("Z"), file, name("A")).unwrap();
        assert_eq!(
            model.enumerate_page_typed(root, Some(cursor), &mut rows),
            Err(GigaFsModelError::StaleCursor)
        );
        assert_eq!(rows, expected);
    }

    #[test]
    fn child_summary_tracks_immediate_slots_and_preserves_pages() {
        let mut model = GigaFsNestedModel::<3, 2>::new(volume()).unwrap();
        let root = model.root();
        let counts = |directories, files, remaining_slots| {
            Ok(GigaFsChildSummary { directories, files, remaining_slots })
        };
        assert_eq!(model.child_summary(root), counts(0, 0, 2));
        let dir = model.create(root, name("dir"), StorageObjectKind::Directory).unwrap();
        assert_eq!(model.child_summary(root), counts(1, 0, 1));
        let leaf = model.create(dir, name("leaf"), StorageObjectKind::File).unwrap();
        let file = model.create(root, name("file"), StorageObjectKind::File).unwrap();

        let sentinel = (name("unused"), root, StorageObjectKind::File);
        let mut rows = [sentinel; 2];
        let (_, cursor) = model.enumerate_page_typed(root, None, &mut rows[..1]).unwrap();
        assert!(cursor.is_some());
        assert_eq!(model.child_summary(root), counts(1, 1, 0));
        assert_eq!(model.child_summary(dir), counts(0, 1, 1));
        assert_eq!(
            model.enumerate_page_typed(root, cursor, &mut rows[1..]),
            Ok((1, None))
        );
        assert_eq!(
            rows,
            [
                (name("dir"), dir, StorageObjectKind::Directory),
                (name("file"), file, StorageObjectKind::File),
            ]
        );

        model.rename(root, name("file"), file, name("new")).unwrap();
        assert_eq!(model.child_summary(root), counts(1, 1, 0));
        model.remove_empty_file(dir, name("leaf"), leaf).unwrap();
        model.retire_empty_directory(root, name("dir"), dir).unwrap();
        assert_eq!(model.child_summary(root), counts(0, 1, 1));
        let replacement = model
            .create(root, name("dir"), StorageObjectKind::Directory)
            .unwrap();
        assert_eq!(model.child_summary(root), counts(1, 1, 0));
        assert_eq!(model.child_summary(replacement), counts(0, 0, 2));
        assert_eq!(model.child_summary(dir), Err(DirectoryError::WrongDirectory.into()));
        let foreign = GigaFsNestedModel::<1, 1>::new(VolumeId::new([9; 16]).unwrap()).unwrap();
        assert_eq!(
            model.child_summary(foreign.root()),
            Err(DirectoryError::WrongVolume.into())
        );
    }

    #[test]
    fn ancestry_path_is_current_relative_bounded_and_read_only() {
        let mut model = GigaFsNestedModel::<4, 2>::new(volume()).unwrap();
        let root = model.root();
        let a = model.create(root, name("a"), StorageObjectKind::Directory).unwrap();
        let b = model.create(a, name("\u{e9}"), StorageObjectKind::Directory).unwrap();
        let c = model.create(b, name("c"), StorageObjectKind::Directory).unwrap();
        model.create(a, name("file"), StorageObjectKind::File).unwrap();

        let sentinel = (name("unused"), root);
        let mut path = [sentinel; 4];
        assert_eq!(model.ancestry_path(root, root, &mut []), Ok(0));
        assert_eq!(model.ancestry_path(root, c, &mut path[..2]), Err(DirectoryError::Capacity.into()));
        assert_eq!(path, [sentinel; 4]);
        assert_eq!(model.ancestry_path(root, c, &mut path), Ok(3));
        assert_eq!(path, [(name("a"), a), (name("\u{e9}"), b), (name("c"), c), sentinel]);

        model.rename(a, name("\u{e9}"), b, name("B")).unwrap();
        let mut page = [sentinel];
        let (_, cursor) = model.enumerate_page(a, None, &mut page).unwrap();
        assert!(cursor.is_some());
        path.fill(sentinel);
        assert_eq!(model.ancestry_path(a, c, &mut path), Ok(2));
        let expected = [(name("B"), b), (name("c"), c), sentinel, sentinel];
        assert_eq!(path, expected);
        assert_eq!(model.ancestry_path(c, b, &mut path), Err(DirectoryError::NotFound.into()));
        let foreign = GigaFsNestedModel::<1, 1>::new(VolumeId::new([8; 16]).unwrap()).unwrap();
        assert_eq!(
            model.ancestry_path(root, foreign.root(), &mut path),
            Err(DirectoryError::WrongVolume.into())
        );
        assert_eq!(path, expected);
        assert_eq!(model.enumerate_page(a, cursor, &mut page), Ok((1, None)));

        model.retire_empty_directory(b, name("c"), c).unwrap();
        assert_eq!(model.ancestry_path(root, c, &mut path), Err(DirectoryError::WrongDirectory.into()));
        assert_eq!(path, expected);
    }

    #[test]
    fn locate_binding_follows_rename_and_move_without_invalidating_a_page() {
        let mut model = GigaFsNestedModel::<3, 2>::new(volume()).unwrap();
        let root = model.root();
        let left = model.create(root, name("left"), StorageObjectKind::Directory).unwrap();
        let right = model.create(root, name("right"), StorageObjectKind::Directory).unwrap();
        let file = model.create(left, name("old"), StorageObjectKind::File).unwrap();
        let tail = model.create(right, name("tail"), StorageObjectKind::File).unwrap();
        assert_eq!(model.locate_binding(root), Ok(None));
        assert_eq!(
            model.locate_binding(left),
            Ok(Some((root, name("left"), StorageObjectKind::Directory)))
        );
        assert_eq!(
            model.locate_binding(file),
            Ok(Some((left, name("old"), StorageObjectKind::File)))
        );
        model.rename(left, name("old"), file, name("renamed")).unwrap();
        assert_eq!(
            model.locate_binding(file),
            Ok(Some((left, name("renamed"), StorageObjectKind::File)))
        );
        model.move_empty_file(left, name("renamed"), file, right, name("moved")).unwrap();
        let mut page = [(name("unused"), root)];
        let (_, cursor) = model.enumerate_page(right, None, &mut page).unwrap();
        assert!(cursor.is_some());
        let next_id = model.allocator.peek();
        assert_eq!(
            model.locate_binding(file),
            Ok(Some((right, name("moved"), StorageObjectKind::File)))
        );
        let foreign = GigaFsNestedModel::<1, 1>::new(VolumeId::new([8; 16]).unwrap()).unwrap();
        assert_eq!(
            model.locate_binding(foreign.root()),
            Err(DirectoryError::WrongVolume.into())
        );
        assert_eq!(model.allocator.peek(), next_id);
        assert_eq!(model.enumerate_page(right, cursor, &mut page), Ok((1, None)));
        assert_eq!(page, [(name("tail"), tail)]);
        model.remove_empty_file(right, name("moved"), file).unwrap();
        assert_eq!(model.locate_binding(file), Err(DirectoryError::NotFound.into()));
    }

    #[test]
    fn remaining_directory_slots_track_retirement_independently_of_parent_entries() {
        let mut model = GigaFsNestedModel::<2, 3>::new(volume()).unwrap();
        let root = model.root();
        assert_eq!(model.remaining_directory_slots(), 1);
        let directory = model
            .create(root, name("dir"), StorageObjectKind::Directory)
            .unwrap();
        assert_eq!(model.remaining_directory_slots(), 0);
        let file = model
            .create(root, name("file"), StorageObjectKind::File)
            .unwrap();
        assert_eq!(model.child_summary(root).unwrap().remaining_slots, 1);
        assert_eq!(
            model.create(root, name("other"), StorageObjectKind::Directory),
            Err(DirectoryError::Capacity.into())
        );

        let mut output = [(name("unused"), root)];
        let (_, cursor) = model.enumerate_page(root, None, &mut output).unwrap();
        assert!(cursor.is_some());
        let next_id = model.allocator.peek();
        assert_eq!(model.remaining_directory_slots(), 0);
        assert_eq!(model.allocator.peek(), next_id);
        assert_eq!(model.enumerate_page(root, cursor, &mut output), Ok((1, None)));
        assert_eq!(output, [(name("file"), file)]);

        model.retire_empty_directory(root, name("dir"), directory).unwrap();
        assert_eq!(model.remaining_directory_slots(), 1);
        let recreated = model
            .create(root, name("dir"), StorageObjectKind::Directory)
            .unwrap();
        assert_ne!(recreated, directory);
        assert_eq!(model.remaining_directory_slots(), 0);
    }

    #[test]
    fn ancestry_components_round_trip_to_a_file_at_the_depth_bound() {
        let mut model = GigaFsNestedModel::<3, 1>::new(volume()).unwrap();
        let root = model.root();
        let first = model
            .create(root, name("first"), StorageObjectKind::Directory)
            .unwrap();
        let last = model
            .create(first, name("old"), StorageObjectKind::Directory)
            .unwrap();
        let file = model
            .create(last, name("leaf"), StorageObjectKind::File)
            .unwrap();

        let mut bindings = [(name("unused"), root); 2];
        assert_eq!(model.ancestry_path(root, last, &mut bindings), Ok(2));
        let old_path = [bindings[0].0, bindings[1].0, name("leaf")];

        model.rename(first, name("old"), last, name("\u{e9}")).unwrap();
        assert_eq!(model.ancestry_path(root, last, &mut bindings), Ok(2));
        let (parent, leaf, kind) = model.locate_binding(file).unwrap().unwrap();
        assert_eq!((parent, kind), (last, StorageObjectKind::File));
        let current_path = [bindings[0].0, bindings[1].0, leaf];
        assert_eq!(
            model.resolve_typed(root, &current_path),
            Ok((file, StorageObjectKind::File))
        );
        assert_eq!(
            model.resolve_typed(root, &old_path),
            Err(DirectoryError::NotFound.into())
        );
    }

    #[test]
    fn ancestry_path_follows_a_moved_subtree_from_its_new_ancestor() {
        let mut model = GigaFsNestedModel::<5, 2>::new(volume()).unwrap();
        let root = model.root();
        let left = model
            .create(root, name("left"), StorageObjectKind::Directory)
            .unwrap();
        let right = model
            .create(root, name("right"), StorageObjectKind::Directory)
            .unwrap();
        let branch = model
            .create(left, name("branch"), StorageObjectKind::Directory)
            .unwrap();
        let leaf = model
            .create(branch, name("leaf"), StorageObjectKind::Directory)
            .unwrap();
        model
            .move_directory(left, name("branch"), branch, right, name("moved"))
            .unwrap();

        let sentinel = (name("unused"), root);
        let mut output = [sentinel; 3];
        assert_eq!(
            model.ancestry_path(left, leaf, &mut output),
            Err(DirectoryError::NotFound.into())
        );
        assert_eq!(output, [sentinel; 3]);
        assert_eq!(model.ancestry_path(right, leaf, &mut output), Ok(2));
        assert_eq!(output, [(name("moved"), branch), (name("leaf"), leaf), sentinel]);
    }

    #[test]
    fn moved_directory_and_same_name_file_have_distinct_live_bindings() {
        let mut model = GigaFsNestedModel::<4, 2>::new(volume()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let left = model.create(root, name("left"), directory).unwrap();
        let right = model.create(root, name("right"), directory).unwrap();
        let branch = model.create(left, name("branch"), directory).unwrap();
        let leaf = model.create(branch, name("leaf"), file).unwrap();
        assert_eq!(model.resolve_typed(left, &[name("branch")]), Ok((branch, directory)));

        model.move_directory(left, name("branch"), branch, right, name("moved")).unwrap();
        let replacement = model.create(left, name("branch"), file).unwrap();
        assert_ne!(branch, replacement);
        assert_eq!(model.resolve_typed(left, &[name("branch")]), Ok((replacement, file)));
        assert_eq!(model.locate_binding(branch), Ok(Some((right, name("moved"), directory))));
        assert_eq!(model.locate_binding(leaf), Ok(Some((branch, name("leaf"), file))));

        // Ancestry describes the synthetic model. Storage establishes the caller's view.
        let sentinel = (name("unused"), root);
        let mut path = [sentinel; 1];
        assert_eq!(model.ancestry_path(left, branch, &mut path), Err(DirectoryError::NotFound.into()));
        assert_eq!(path, [sentinel]);
        assert_eq!(model.ancestry_path(right, branch, &mut path), Ok(1));
        assert_eq!(path, [(name("moved"), branch)]);
        assert_eq!(model.resolve_typed(right, &[path[0].0, name("leaf")]), Ok((leaf, file)));
    }

    #[test]
    fn borrowed_visit_matches_typed_listing_across_pages() {
        let mut model = GigaFsNestedModel::<2, 10>::new(volume()).unwrap();
        let root = model.root();
        model.create(root, name("inner"), StorageObjectKind::Directory).unwrap();
        let labels = ["z", "a", "\u{e9}", "e\u{301}", "a0", "b", "q", "A", "aa"];
        let sentinel = (name("unused"), root, StorageObjectKind::File);
        let mut inserted = 0;
        for size in [1, 4, 5, 10] {
            for &label in &labels[inserted..size - 1] {
                model.create(root, name(label), StorageObjectKind::File).unwrap();
            }
            inserted = size - 1;
            let mut expected = [sentinel; 10];
            assert_eq!(model.enumerate_typed(root, &mut expected), Ok(size));
            let mut visited = 0;
            let mut probes = 0;
            let mut observe = |label, object, kind| {
                assert_eq!((label, object, kind), expected[visited]);
                assert_eq!(model.resolve_typed(root, &[label]), Ok((object, kind)));
                visited += 1;
            };
            model.visit_children(root, &mut observe).unwrap();
            assert_eq!(visited, size);

            let mut visited = 0;
            let outcome = model
                .visit_children_with_probe(root, |label, object, kind| {
                    assert_eq!((label, object, kind), expected[visited]);
                    visited += 1;
                    ControlFlow::<()>::Continue(())
                }, || probes += 1)
                .unwrap();
            assert_eq!(outcome, ControlFlow::Continue(()));
            assert_eq!(visited, size);
            assert_eq!(probes, size);
        }
    }

    #[test]
    fn borrowed_visit_finishes_an_empty_directory_without_callbacks() {
        let mut model = GigaFsNestedModel::<2, 1>::new(volume()).unwrap();
        let root = model.root();
        let empty = model.create(root, name("empty"), StorageObjectKind::Directory).unwrap();
        assert_eq!(model.enumerate_typed(empty, &mut []), Ok(0));
        let mut calls = 0;

        assert_eq!(model.visit_children(empty, |_, _, _| calls += 1), Ok(()));
        assert_eq!(
            model.visit_children_until(empty, |_, _, _| ControlFlow::Break(())),
            Ok(ControlFlow::Continue(()))
        );
        assert_eq!(calls, 0);
    }

    #[test]
    fn borrowed_visit_can_break_on_the_third_ordered_child() {
        let mut model = GigaFsNestedModel::<1, 6>::new(volume()).unwrap();
        let root = model.root();
        for label in ["z", "\u{e9}", "b", "A", "a", "e\u{301}"] {
            model.create(root, name(label), StorageObjectKind::File).unwrap();
        }
        let expected = [name("A"), name("a"), name("b")];
        let third = model.lookup(root, expected[2]).unwrap();
        let mut calls = 0;
        let result = model.visit_children_until(root, |label, object, kind| {
            assert_eq!(label, expected[calls]);
            assert_eq!(model.resolve_typed(root, &[label]), Ok((object, kind)));
            calls += 1;
            if calls == expected.len() {
                ControlFlow::Break(object)
            } else {
                ControlFlow::Continue(())
            }
        });
        assert_eq!(result, Ok(ControlFlow::Break(third)));
        assert_eq!(calls, expected.len());
    }

    fn volume() -> VolumeId {
        VolumeId::new([7; 16]).unwrap()
    }

    #[test]
    fn parent_local_exact_names_and_bounded_traversal() {
        let mut model = GigaFsNestedModel::<3, 4>::new(volume()).unwrap();
        let root = model.root();
        let left = model
            .create(root, name("left"), StorageObjectKind::Directory)
            .unwrap();
        let right = model
            .create(root, name("right"), StorageObjectKind::Directory)
            .unwrap();
        let upper = model
            .create(left, name("A"), StorageObjectKind::File)
            .unwrap();
        let lower = model
            .create(left, name("a"), StorageObjectKind::File)
            .unwrap();
        let other = model
            .create(right, name("A"), StorageObjectKind::File)
            .unwrap();
        let composed = model
            .create(left, name("\u{00E9}"), StorageObjectKind::File)
            .unwrap();
        let decomposed = model
            .create(left, name("e\u{301}"), StorageObjectKind::File)
            .unwrap();
        assert_eq!(model.resolve(root, &[name("left"), name("A")]), Ok(upper));
        assert_eq!(model.lookup(left, name("a")), Ok(lower));
        assert_eq!(model.lookup(right, name("A")), Ok(other));
        assert_eq!(model.lookup(left, name("\u{00E9}")), Ok(composed));
        assert_eq!(model.lookup(left, name("e\u{301}")), Ok(decomposed));
        assert_ne!(composed, decomposed);
        let (_, composed_name, _) = model.locate_binding(composed).unwrap().unwrap();
        let (_, decomposed_name, _) = model.locate_binding(decomposed).unwrap().unwrap();
        assert_eq!(composed_name.as_str().as_bytes(), &[0xC3, 0xA9]);
        assert_eq!(decomposed_name.as_str().as_bytes(), &[0x65, 0xCC, 0x81]);
        assert_eq!(
            model.lookup(right, name("a")),
            Err(DirectoryError::NotFound.into())
        );
        assert_eq!(
            model.resolve(root, &[name("left"), name("A"), name("x")]),
            Err(DirectoryError::WrongDirectory.into())
        );
        assert_eq!(
            model.resolve(root, &[name("x"); 4]),
            Err(DirectoryError::Capacity.into())
        );
        assert_eq!(
            model.create(upper, name("x"), StorageObjectKind::File),
            Err(DirectoryError::WrongDirectory.into())
        );
    }

    #[test]
    fn rename_preserves_subtree_and_refuses_stale_expected_identity() {
        let mut model = GigaFsNestedModel::<3, 2>::new(volume()).unwrap();
        let root = model.root();
        let child = model
            .create(root, name("old"), StorageObjectKind::Directory)
            .unwrap();
        let leaf = model
            .create(child, name("leaf"), StorageObjectKind::File)
            .unwrap();
        model.rename(root, name("old"), child, name("new")).unwrap();
        assert_eq!(
            model.lookup(root, name("old")),
            Err(DirectoryError::NotFound.into())
        );
        assert_eq!(model.lookup(root, name("new")), Ok(child));
        assert_eq!(model.resolve(root, &[name("new"), name("leaf")]), Ok(leaf));
        let replacement = model
            .create(root, name("old"), StorageObjectKind::Directory)
            .unwrap();
        let generation = model.directory(root).unwrap().generation();
        assert_eq!(
            model.rename(root, name("old"), child, name("wrong")),
            Err(GigaFsModelError::StaleObject)
        );
        assert_eq!(
            model.rename(root, name("old"), replacement, name("new")),
            Err(DirectoryError::AlreadyExists.into())
        );
        assert_eq!(model.directory(root).unwrap().generation(), generation);
        assert_eq!(model.lookup(root, name("old")), Ok(replacement));
        assert_eq!(
            model.lookup(root, name("wrong")),
            Err(DirectoryError::NotFound.into())
        );
        assert_eq!(model.lookup(child, name("leaf")), Ok(leaf));
        model
            .rename(root, name("old"), replacement, name("free"))
            .unwrap();
    }

    #[test]
    fn parent_pages_match_whole_listing_and_track_only_their_parent() {
        let mut model = GigaFsNestedModel::<4, 3>::new(volume()).unwrap();
        let root = model.root();
        let left = model
            .create(root, name("left"), StorageObjectKind::Directory)
            .unwrap();
        let right = model
            .create(root, name("right"), StorageObjectKind::Directory)
            .unwrap();
        let empty = model
            .create(root, name("empty"), StorageObjectKind::Directory)
            .unwrap();
        let last = model
            .create(left, name("\u{00E9}"), StorageObjectKind::File)
            .unwrap();
        let first = model
            .create(left, name("A"), StorageObjectKind::File)
            .unwrap();
        let other = model
            .create(right, name("A"), StorageObjectKind::File)
            .unwrap();
        model
            .create(right, name("z"), StorageObjectKind::File)
            .unwrap();
        let sentinel = (name("sentinel"), root);

        let mut whole = [sentinel; 3];
        assert_eq!(model.enumerate(left, &mut whole), Ok(2));
        assert_eq!(whole, [(name("A"), first), (name("\u{00E9}"), last), sentinel]);
        assert_eq!(model.enumerate(right, &mut whole[..2]), Ok(2));
        assert_eq!(whole[0], (name("A"), other));
        assert_eq!(model.enumerate(left, &mut whole), Ok(2));

        let mut page = [sentinel; 1];
        assert_eq!(
            model.enumerate(left, &mut page),
            Err(DirectoryError::Capacity.into())
        );
        assert_eq!(page, [sentinel]);
        assert_eq!(
            model.enumerate_page(left, None, &mut []),
            Err(DirectoryError::Capacity.into())
        );
        assert_eq!(model.enumerate_page(empty, None, &mut []), Ok((0, None)));
        assert_eq!(model.enumerate(empty, &mut page), Ok(0));
        assert_eq!(page, [sentinel]);

        let (written, cursor) = model.enumerate_page(left, None, &mut page).unwrap();
        assert_eq!(written, 1);
        assert_eq!(page, whole[..1]);
        let cursor = cursor.unwrap();
        page.fill(sentinel);
        assert_eq!(
            model.enumerate_page(right, Some(cursor), &mut page),
            Err(DirectoryError::WrongDirectory.into())
        );
        assert_eq!(page, [sentinel]);

        model.rename(right, name("A"), other, name("B")).unwrap();
        assert_eq!(
            model.enumerate_page(left, Some(cursor), &mut page),
            Ok((1, None))
        );
        assert_eq!(page, whole[1..2]);
        model.rename(left, name("\u{00E9}"), last, name("B")).unwrap();
        page.fill(sentinel);
        assert_eq!(
            model.enumerate_page(left, Some(cursor), &mut page),
            Err(GigaFsModelError::StaleCursor)
        );
        assert_eq!(page, [sentinel]);
    }

    #[test]
    fn typed_page_restart_distinguishes_native_name_reuse_from_renamed_identity() {
        let mut model = GigaFsNestedModel::<1, 3>::new(volume()).unwrap();
        let root = model.root();
        let file = StorageObjectKind::File;
        let decomposed = name("é");
        let composed = name("é");
        let renamed = name("é-revised");
        let selected = model.create(root, decomposed, file).unwrap();
        let peer = model.create(root, composed, file).unwrap();

        let sentinel = [(name("sentinel"), root, StorageObjectKind::Directory)];
        let mut page = sentinel;
        let (written, cursor) = model.enumerate_page_typed(root, None, &mut page).unwrap();
        assert_eq!(written, 1);
        assert_eq!(page, [(decomposed, selected, file)]);
        let cursor = cursor.unwrap();

        model.rename(root, decomposed, selected, renamed).unwrap();
        let replacement = model.create(root, decomposed, file).unwrap();
        assert_ne!(replacement, selected);
        page = sentinel;
        assert_eq!(
            model.enumerate_page_typed(root, Some(cursor), &mut page),
            Err(GigaFsModelError::StaleCursor)
        );
        assert_eq!(page, sentinel);

        let mut cursor = None;
        for (index, expected) in [
            (decomposed, replacement, file),
            (composed, peer, file),
            (renamed, selected, file),
        ]
        .into_iter()
        .enumerate()
        {
            let (written, next) = model.enumerate_page_typed(root, cursor, &mut page).unwrap();
            assert_eq!(written, 1);
            assert_eq!(page, [expected]);
            assert_eq!(model.lookup(root, expected.0), Ok(expected.1));
            assert_eq!(next.is_some(), index < 2);
            cursor = next;
        }
    }

    #[test]
    fn subtree_star_visits_in_name_order_and_stops_at_prefix() {
        let mut model = GigaFsNestedModel::<1, 3>::new(volume()).unwrap();
        let root = model.root();
        let file = StorageObjectKind::File;
        assert_eq!(
            model.visit_subtree_until(root, 1, |_, _, _, _, _| -> ControlFlow<()> {
                panic!("empty subtree emitted a row")
            }),
            Ok(ControlFlow::Continue(()))
        );
        let last = model.create(root, name("\u{00E9}"), file).unwrap();
        let first = model.create(root, name("A"), file).unwrap();
        let middle = model.create(root, name("z"), file).unwrap();
        let expected = [
            (1, root, name("A"), first, file),
            (1, root, name("z"), middle, file),
            (1, root, name("\u{00E9}"), last, file),
        ];
        let mut rows = expected.into_iter();
        assert_eq!(
            model.visit_subtree_until(root, 1, |depth, parent, label, id, kind| {
                assert_eq!(rows.next(), Some((depth, parent, label, id, kind)));
                ControlFlow::<()>::Continue(())
            }),
            Ok(ControlFlow::Continue(()))
        );
        assert_eq!(rows.next(), None);

        let mut calls = 0;
        assert_eq!(
            model.visit_subtree_until(root, 1, |depth, parent, label, id, kind| {
                assert_eq!((depth, parent, label, id, kind), expected[calls]);
                calls += 1;
                if calls == 2 {
                    ControlFlow::Break(id)
                } else {
                    ControlFlow::Continue(())
                }
            }),
            Ok(ControlFlow::Break(middle))
        );
        assert_eq!(calls, 2);
    }

    #[test]
    fn subtree_depth_and_move_keep_ids_inside_the_selected_view() {
        let mut model = GigaFsNestedModel::<5, 2>::new(volume()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let view = model.create(root, name("view"), directory).unwrap();
        model.create(root, name("outside"), file).unwrap();
        let right = model.create(view, name("right"), directory).unwrap();
        let left = model.create(view, name("left"), directory).unwrap();
        let branch = model.create(left, name("branch"), directory).unwrap();
        let leaf = model.create(branch, name("leaf"), file).unwrap();
        let common = [
            (1, view, name("left"), left, directory),
            (1, view, name("right"), right, directory),
        ];
        let check = |model: &GigaFsNestedModel<5, 2>, bound, expected: &[_]| {
            let mut rows = expected.iter();
            assert_eq!(
                model.visit_subtree_until(view, bound, |depth, parent, label, id, kind| {
                    assert_eq!(rows.next(), Some(&(depth, parent, label, id, kind)));
                    ControlFlow::<()>::Continue(())
                }),
                Ok(ControlFlow::Continue(()))
            );
            assert_eq!(rows.next(), None);
        };

        check(&model, 0, &[]);
        check(&model, 1, &common);
        check(
            &model,
            3,
            &[
                common[0],
                common[1],
                (2, left, name("branch"), branch, directory),
                (3, branch, name("leaf"), leaf, file),
            ],
        );
        model
            .move_directory(left, name("branch"), branch, right, name("moved"))
            .unwrap();
        check(
            &model,
            5,
            &[
                common[0],
                common[1],
                (2, right, name("moved"), branch, directory),
                (3, branch, name("leaf"), leaf, file),
            ],
        );

        let foreign = StorageObjectId::new(VolumeId::new([8; 16]).unwrap(), 1).unwrap();
        let unexpected = |_, _, _, _, _| -> ControlFlow<()> { panic!("refused visit emitted a row") };
        assert_eq!(
            model.visit_subtree_until(foreign, 1, unexpected),
            Err(DirectoryError::WrongVolume.into())
        );
        assert_eq!(
            model.visit_subtree_until(view, 6, unexpected),
            Err(DirectoryError::Capacity.into())
        );
    }

    #[test]
    fn typed_picker_resumes_then_repairs_focus_from_visible_rows() {
        let mut model = GigaFsNestedModel::<3, 2>::new(volume()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let view = model.create(root, name("picker"), directory).unwrap();
        let sibling = model.create(root, name("sibling"), directory).unwrap();
        let draft = model.create(view, name("draft"), file).unwrap();
        let other = model.create(view, name("notes"), file).unwrap();
        let sentinel = (name("sentinel"), root, directory);
        let mut first = [sentinel];
        let (written, cursor) = model.enumerate_page_typed(view, None, &mut first).unwrap();
        assert_eq!(written, 1);
        assert_eq!(first, [(name("draft"), draft, file)]);
        let focus = first[0].1;
        let cursor = cursor.unwrap();

        model.create(sibling, name("unrelated"), file).unwrap();
        let mut next = [sentinel];
        assert_eq!(
            model.enumerate_page_typed(view, Some(cursor), &mut next),
            Ok((1, None))
        );
        assert_eq!(next, [(name("notes"), other, file)]);
        assert_eq!(first[0].1, focus);

        model.rename(view, name("draft"), draft, name("essay")).unwrap();
        next.fill(sentinel);
        assert_eq!(
            model.enumerate_page_typed(view, Some(cursor), &mut next),
            Err(GigaFsModelError::StaleCursor)
        );
        assert_eq!(next, [sentinel]);

        // This picker uses its existing refresh control when no visible row matches.
        let restore_focus = |visible: &[(StorageName, StorageObjectId, StorageObjectKind)]| {
            visible.iter().find(|row| row.1 == focus).map(|row| row.1)
        };
        let (written, _) = model.enumerate_page_typed(view, None, &mut first).unwrap();
        assert_eq!(first, [(name("essay"), draft, file)]);
        assert_eq!(restore_focus(&first[..written]), Some(draft));

        model
            .move_empty_file(view, name("essay"), draft, sibling, name("essay"))
            .unwrap();
        let replacement = model.create(view, name("essay"), file).unwrap();
        assert_ne!(replacement, draft);
        let mut refreshed = [sentinel; 2];
        assert_eq!(model.enumerate_page_typed(view, None, &mut refreshed), Ok((2, None)));
        assert_eq!(
            refreshed,
            [(name("essay"), replacement, file), (name("notes"), other, file)]
        );
        assert_eq!(restore_focus(&refreshed), None);
    }

    #[test]
    fn capacity_and_foreign_refusals_preserve_slots_and_allocator() {
        assert!(matches!(
            GigaFsNestedModel::<0, 1>::new(volume()),
            Err(GigaFsModelError::Directory(DirectoryError::Capacity))
        ));
        let mut model = GigaFsNestedModel::<2, 1>::new(volume()).unwrap();
        let root = model.root();
        let child = model
            .create(root, name("child"), StorageObjectKind::Directory)
            .unwrap();
        let foreign = StorageObjectId::new(VolumeId::new([8; 16]).unwrap(), 1).unwrap();
        assert_eq!(
            model.create(root, name("full"), StorageObjectKind::File),
            Err(DirectoryError::Capacity.into())
        );
        assert_eq!(
            model.create(child, name("full"), StorageObjectKind::Directory),
            Err(DirectoryError::Capacity.into())
        );
        assert_eq!(
            model.create(child, name("kind"), StorageObjectKind::Volume),
            Err(DirectoryError::InvalidKind.into())
        );
        assert_eq!(
            model.create(foreign, name("foreign"), StorageObjectKind::File),
            Err(DirectoryError::WrongVolume.into())
        );
        assert_eq!(model.directory(root).unwrap().generation(), 2);
        assert_eq!(model.directory(child).unwrap().generation(), 1);
        let file = model
            .create(child, name("file"), StorageObjectKind::File)
            .unwrap();
        assert_eq!(file, StorageObjectId::new(volume(), 3).unwrap());
        assert_eq!(model.lookup(child, name("file")), Ok(file));
    }

    #[test]
    fn inspection_is_exact_and_keeps_the_parent_cursor_valid() {
        let mut model = GigaFsNestedModel::<4, 3>::new(volume()).unwrap();
        let root = model.root();
        let left = model
            .create(root, name("left"), StorageObjectKind::Directory)
            .unwrap();
        let right = model
            .create(root, name("right"), StorageObjectKind::Directory)
            .unwrap();
        let file = model
            .create(left, name("old"), StorageObjectKind::File)
            .unwrap();
        let child = model
            .create(right, name("old"), StorageObjectKind::Directory)
            .unwrap();
        assert_eq!(
            model.inspect(left, name("old"), Some(file)),
            Ok((name("old"), StorageObjectKind::File, file))
        );
        assert_eq!(
            model.inspect(right, name("old"), None),
            Ok((name("old"), StorageObjectKind::Directory, child))
        );

        model.rename(left, name("old"), file, name("new")).unwrap();
        let replacement = model
            .create(left, name("old"), StorageObjectKind::File)
            .unwrap();
        let mut page = [(name("sentinel"), root)];
        let cursor = model
            .enumerate_page(left, None, &mut page)
            .unwrap()
            .1
            .unwrap();
        let dir = model.directory(left).unwrap();
        let before = (dir.len(), dir.generation());

        assert_eq!(
            model.inspect(left, name("new"), Some(file)),
            Ok((name("new"), StorageObjectKind::File, file))
        );
        assert_eq!(
            model.inspect(left, name("old"), Some(file)),
            Err(GigaFsModelError::StaleObject)
        );
        assert_eq!(
            model.inspect(right, name("old"), Some(file)),
            Err(GigaFsModelError::StaleObject)
        );
        assert_eq!(
            model.inspect(left, name("New"), None),
            Err(DirectoryError::NotFound.into())
        );
        assert_eq!(
            model.inspect(file, name("old"), None),
            Err(DirectoryError::WrongDirectory.into())
        );
        let missing = StorageObjectId::new(volume(), 99).unwrap();
        assert_eq!(
            model.inspect(missing, name("old"), None),
            Err(DirectoryError::WrongDirectory.into())
        );
        let dir = model.directory(left).unwrap();
        assert_eq!((dir.len(), dir.generation()), before);
        assert_eq!(
            model.enumerate_page(left, Some(cursor), &mut page),
            Ok((1, None))
        );
        assert_eq!(page, [(name("old"), replacement)]);
    }

    #[test]
    fn removing_an_empty_file_checks_identity_and_invalidates_only_its_parent() {
        let mut model = GigaFsNestedModel::<4, 3>::new(volume()).unwrap();
        let root = model.root();
        let left = model
            .create(root, name("left"), StorageObjectKind::Directory)
            .unwrap();
        let right = model
            .create(root, name("right"), StorageObjectKind::Directory)
            .unwrap();
        let file = model
            .create(left, name("same"), StorageObjectKind::File)
            .unwrap();
        let other = model
            .create(right, name("same"), StorageObjectKind::File)
            .unwrap();
        let dir = model
            .create(left, name("dir"), StorageObjectKind::Directory)
            .unwrap();
        let tail = model
            .create(right, name("tail"), StorageObjectKind::File)
            .unwrap();
        let sentinel = (name("unused"), root);
        let mut page = [sentinel];
        let left_cursor = model
            .enumerate_page(left, None, &mut page)
            .unwrap()
            .1
            .unwrap();
        let right_cursor = model
            .enumerate_page(right, None, &mut page)
            .unwrap()
            .1
            .unwrap();
        let before = [(name("dir"), dir), (name("same"), file)];
        let right_before = [(name("same"), other), (name("tail"), tail)];
        let left_generation = model.directory(left).unwrap().generation();
        let right_generation = model.directory(right).unwrap().generation();
        let next_id = model.allocator.peek().unwrap();
        let foreign = StorageObjectId::new(VolumeId::new([8; 16]).unwrap(), 1).unwrap();

        for (parent, spelling, expected, error) in [
            (left, "Same", file, DirectoryError::NotFound.into()),
            (right, "same", file, GigaFsModelError::StaleObject),
            (left, "same", other, GigaFsModelError::StaleObject),
            (left, "dir", dir, DirectoryError::InvalidKind.into()),
            (file, "same", file, DirectoryError::WrongDirectory.into()),
            (foreign, "same", file, DirectoryError::WrongVolume.into()),
            (left, "same", foreign, DirectoryError::WrongVolume.into()),
        ] {
            assert_eq!(
                model.remove_empty_file(parent, name(spelling), expected),
                Err(error)
            );
            let mut observed = [sentinel; 2];
            assert_eq!(model.enumerate(left, &mut observed), Ok(2));
            assert_eq!(observed, before);
            assert_eq!(model.enumerate(right, &mut observed), Ok(2));
            assert_eq!(observed, right_before);
            assert_eq!(model.directory(left).unwrap().generation(), left_generation);
            assert_eq!(
                model.directory(right).unwrap().generation(),
                right_generation
            );
            assert_eq!(model.allocator.peek(), Ok(next_id));
        }
        assert_eq!(
            model.enumerate_page(left, Some(left_cursor), &mut page),
            Ok((1, None))
        );
        assert_eq!(page, [(name("same"), file)]);
        model.remove_empty_file(left, name("same"), file).unwrap();
        assert_eq!(
            model.lookup(left, name("same")),
            Err(DirectoryError::NotFound.into())
        );
        assert_eq!(model.directory(left).unwrap().len(), 1);
        assert_eq!(
            model.directory(left).unwrap().generation(),
            left_generation + 1
        );
        assert_eq!(model.allocator.peek(), Ok(next_id));
        page.fill(sentinel);
        assert_eq!(
            model.enumerate_page(left, Some(left_cursor), &mut page),
            Err(GigaFsModelError::StaleCursor)
        );
        assert_eq!(page, [sentinel]);
        assert_eq!(
            model.enumerate_page(right, Some(right_cursor), &mut page),
            Ok((1, None))
        );
        assert_eq!(page, [(name("tail"), tail)]);

        let replacement = model
            .create(left, name("same"), StorageObjectKind::File)
            .unwrap();
        assert_eq!(replacement, next_id);
        assert_ne!(replacement, file);
        assert_eq!(
            model.remove_empty_file(left, name("same"), file),
            Err(GigaFsModelError::StaleObject)
        );
        assert_eq!(model.lookup(left, name("same")), Ok(replacement));
    }

    #[test]
    fn moving_empty_file_fills_last_destination_slot_and_releases_source_slot() {
        let mut model = GigaFsNestedModel::<4, 2>::new(volume()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let source = model.create(root, name("source"), directory).unwrap();
        let destination = model.create(root, name("destination"), directory).unwrap();
        let child = model.create(source, name("child"), file).unwrap();
        model.create(destination, name("subdir"), directory).unwrap();
        let counts = |directories, files, remaining_slots| {
            Ok(GigaFsChildSummary { directories, files, remaining_slots })
        };

        assert_eq!(model.child_summary(source), counts(0, 1, 1));
        assert_eq!(model.child_summary(destination), counts(1, 0, 1));
        assert_eq!(model.remaining_directory_slots(), 0);

        model
            .move_empty_file(source, name("child"), child, destination, name("child"))
            .unwrap();

        assert_eq!(model.child_summary(source), counts(0, 0, 2));
        assert_eq!(model.child_summary(destination), counts(1, 1, 0));
        assert_eq!(model.remaining_directory_slots(), 0);
        assert_eq!(model.resolve_typed(destination, &[name("child")]), Ok((child, file)));
    }

    #[test]
    fn moving_an_empty_file_preserves_identity_and_scopes_cursor_invalidation() {
        let mut model = GigaFsNestedModel::<4, 3>::new(volume()).unwrap();
        let root = model.root();
        let src = model
            .create(root, name("src"), StorageObjectKind::Directory)
            .unwrap();
        let dst = model
            .create(root, name("dst"), StorageObjectKind::Directory)
            .unwrap();
        let third = model
            .create(root, name("third"), StorageObjectKind::Directory)
            .unwrap();
        let moved = model
            .create(src, name("\u{00E9}"), StorageObjectKind::File)
            .unwrap();
        let stays = model
            .create(src, name("a"), StorageObjectKind::File)
            .unwrap();
        let first = model
            .create(dst, name("A"), StorageObjectKind::File)
            .unwrap();
        let last = model
            .create(dst, name("z"), StorageObjectKind::File)
            .unwrap();
        model
            .create(third, name("a"), StorageObjectKind::File)
            .unwrap();
        let third_last = model
            .create(third, name("z"), StorageObjectKind::File)
            .unwrap();
        let sentinel = (name("unused"), root);
        let mut page = [sentinel];
        let src_cursor = model
            .enumerate_page(src, None, &mut page)
            .unwrap()
            .1
            .unwrap();
        let dst_cursor = model
            .enumerate_page(dst, None, &mut page)
            .unwrap()
            .1
            .unwrap();
        let third_cursor = model
            .enumerate_page(third, None, &mut page)
            .unwrap()
            .1
            .unwrap();
        let next_id = model.allocator.peek();
        let foreign = StorageObjectId::new(VolumeId::new([8; 16]).unwrap(), 1).unwrap();

        for (parent, old, id, target, new, error) in [
            (
                src,
                "e\u{301}",
                moved,
                dst,
                "m",
                DirectoryError::NotFound.into(),
            ),
            (src, "\u{00E9}", stays, dst, "m", GigaFsModelError::StaleObject),
            (
                src,
                "\u{00E9}",
                foreign,
                dst,
                "m",
                DirectoryError::WrongVolume.into(),
            ),
            (
                src,
                "\u{00E9}",
                moved,
                foreign,
                "m",
                DirectoryError::WrongVolume.into(),
            ),
            (
                src,
                "\u{00E9}",
                moved,
                dst,
                "A",
                DirectoryError::AlreadyExists.into(),
            ),
            (
                root,
                "src",
                src,
                dst,
                "m",
                DirectoryError::InvalidKind.into(),
            ),
            (
                src,
                "\u{00E9}",
                moved,
                src,
                "m",
                DirectoryError::SameDirectory.into(),
            ),
        ] {
            assert_eq!(
                model.move_empty_file(parent, name(old), id, target, name(new)),
                Err(error)
            );
        }
        let mut whole = [sentinel; 3];
        assert_eq!(model.enumerate(src, &mut whole), Ok(2));
        assert_eq!(whole, [(name("a"), stays), (name("\u{00E9}"), moved), sentinel]);
        assert_eq!(model.enumerate(dst, &mut whole), Ok(2));
        assert_eq!(whole[..2], [(name("A"), first), (name("z"), last)]);
        for (parent, cursor, expected) in [
            (src, src_cursor, moved),
            (dst, dst_cursor, last),
            (third, third_cursor, third_last),
        ] {
            assert_eq!(
                model.enumerate_page(parent, Some(cursor), &mut page),
                Ok((1, None))
            );
            assert_eq!(page[0].1, expected);
        }
        assert_eq!(model.allocator.peek(), next_id);

        let dst_index = model.directory_index(dst).unwrap();
        let generation = model.directory(dst).unwrap().generation();
        model.directories[dst_index].as_mut().unwrap().generation = u64::MAX;
        assert_eq!(
            model.move_empty_file(src, name("\u{00E9}"), moved, dst, name("m")),
            Err(DirectoryError::GenerationExhausted.into())
        );
        assert_eq!(model.lookup(src, name("\u{00E9}")), Ok(moved));
        assert_eq!(
            model.lookup(dst, name("m")),
            Err(DirectoryError::NotFound.into())
        );
        model.directories[dst_index].as_mut().unwrap().generation = generation;

        model
            .move_empty_file(src, name("\u{00E9}"), moved, dst, name("m"))
            .unwrap();
        assert_eq!(
            model.lookup(src, name("\u{00E9}")),
            Err(DirectoryError::NotFound.into())
        );
        assert_eq!(model.enumerate(src, &mut page), Ok(1));
        assert_eq!(page, [(name("a"), stays)]);
        assert_eq!(model.enumerate(dst, &mut whole), Ok(3));
        assert_eq!(
            whole,
            [(name("A"), first), (name("m"), moved), (name("z"), last)]
        );
        assert_eq!(
            model.move_empty_file(src, name("a"), stays, dst, name("a")),
            Err(DirectoryError::Capacity.into())
        );
        assert_eq!(model.lookup(src, name("a")), Ok(stays));
        assert_eq!(model.allocator.peek(), next_id);
        page.fill(sentinel);
        assert_eq!(
            model.enumerate_page(src, Some(src_cursor), &mut page),
            Err(GigaFsModelError::StaleCursor)
        );
        assert_eq!(
            model.enumerate_page(dst, Some(dst_cursor), &mut page),
            Err(GigaFsModelError::StaleCursor)
        );
        assert_eq!(page, [sentinel]);
        assert_eq!(
            model.enumerate_page(third, Some(third_cursor), &mut page),
            Ok((1, None))
        );
        assert_eq!(page, [(name("z"), third_last)]);

        let mut cursor = None;
        for entry in whole {
            let (count, next) = model.enumerate_page(dst, cursor, &mut page).unwrap();
            assert_eq!(count, 1);
            assert_eq!(page, [entry]);
            cursor = next;
        }
        assert!(cursor.is_none());
    }

    #[test]
    fn retirement_frees_parent_entry_and_directory_slot_for_separate_insertions() {
        let mut model = GigaFsNestedModel::<4, 2>::new(volume()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let source = model.create(root, name("source"), directory).unwrap();
        let destination = model.create(root, name("destination"), directory).unwrap();
        let retired = model.create(source, name("child"), directory).unwrap();
        let stays = model.create(source, name("stays"), file).unwrap();
        let counts = |directories, files, remaining_slots| {
            Ok(GigaFsChildSummary { directories, files, remaining_slots })
        };
        assert_eq!(model.child_summary(source), counts(1, 1, 0));
        assert_eq!(model.remaining_directory_slots(), 0);

        model.retire_empty_directory(source, name("child"), retired).unwrap();
        assert_eq!(model.child_summary(source), counts(0, 1, 1));
        assert_eq!(model.remaining_directory_slots(), 1);

        let replacement_file = model.create(source, name("child"), file).unwrap();
        assert_ne!(replacement_file, retired);
        assert_eq!(model.child_summary(source), counts(0, 2, 0));
        assert_eq!(model.remaining_directory_slots(), 1);

        let replacement_directory = model.create(destination, name("child"), directory).unwrap();
        assert_ne!(replacement_directory, retired);
        assert_eq!(model.child_summary(destination), counts(1, 0, 1));
        assert_eq!(model.remaining_directory_slots(), 0);
        assert_eq!(model.resolve_typed(source, &[name("child")]), Ok((replacement_file, file)));
        assert_eq!(model.lookup(source, name("stays")), Ok(stays));
        assert_eq!(model.child_summary(retired), Err(DirectoryError::WrongDirectory.into()));
    }

    #[test]
    fn retirement_reuses_a_directory_slot_without_reviving_its_identity() {
        let mut model = GigaFsNestedModel::<3, 2>::new(volume()).unwrap();
        let root = model.root();
        let child = model
            .create(root, name("child"), StorageObjectKind::Directory)
            .unwrap();
        let other = model
            .create(root, name("other"), StorageObjectKind::Directory)
            .unwrap();
        let file = model
            .create(child, name("leaf"), StorageObjectKind::File)
            .unwrap();
        model
            .create(other, name("a"), StorageObjectKind::File)
            .unwrap();
        let last = model
            .create(other, name("z"), StorageObjectKind::File)
            .unwrap();
        let dummy = (name("unused"), root);
        let mut page = [dummy];
        let root_cursor = model
            .enumerate_page(root, None, &mut page)
            .unwrap()
            .1
            .unwrap();
        let other_cursor = model
            .enumerate_page(other, None, &mut page)
            .unwrap()
            .1
            .unwrap();
        let next_id = model.allocator.peek();
        let root_generation = model.directory(root).unwrap().generation();
        let child_generation = model.directory(child).unwrap().generation();

        assert_eq!(
            model.retire_empty_directory(root, name("child"), root),
            Err(DirectoryError::InvalidKind.into())
        );
        assert_eq!(
            model.retire_empty_directory(root, name("child"), other),
            Err(GigaFsModelError::StaleObject)
        );
        assert_eq!(
            model.retire_empty_directory(child, name("leaf"), file),
            Err(DirectoryError::InvalidKind.into())
        );
        assert_eq!(
            model.retire_empty_directory(root, name("child"), child),
            Err(DirectoryError::InvalidState.into())
        );
        assert_eq!(model.allocator.peek(), next_id);
        assert_eq!(model.directory(root).unwrap().generation(), root_generation);
        assert_eq!(
            model.directory(child).unwrap().generation(),
            child_generation
        );
        assert_eq!(model.lookup(root, name("child")), Ok(child));
        assert_eq!(model.lookup(child, name("leaf")), Ok(file));
        assert_eq!(
            model.enumerate_page(root, Some(root_cursor), &mut page),
            Ok((1, None))
        );
        assert_eq!(page, [(name("other"), other)]);

        model.remove_empty_file(child, name("leaf"), file).unwrap();
        assert_eq!(
            model.create(child, name("extra"), StorageObjectKind::Directory),
            Err(DirectoryError::Capacity.into())
        );
        let old_slot = model.directory_index(child).unwrap();
        let root_slot = model.directory_index(root).unwrap();
        model.directories[root_slot].as_mut().unwrap().generation = u64::MAX;
        assert_eq!(
            model.retire_empty_directory(root, name("child"), child),
            Err(DirectoryError::GenerationExhausted.into())
        );
        assert_eq!(model.directory_index(child), Ok(old_slot));
        assert_eq!(model.lookup(root, name("child")), Ok(child));
        assert_eq!(model.allocator.peek(), next_id);
        model.directories[root_slot].as_mut().unwrap().generation = root_generation;

        assert_eq!(
            model.retire_empty_directory(root, name("child"), child),
            Ok(())
        );
        assert!(model.directories[old_slot].is_none());
        assert_eq!(model.directory(root).unwrap().len(), 1);
        assert_eq!(model.allocator.peek(), next_id);
        page.fill(dummy);
        assert_eq!(
            model.enumerate_page(root, Some(root_cursor), &mut page),
            Err(GigaFsModelError::StaleCursor)
        );
        assert_eq!(page, [dummy]);
        assert_eq!(
            model.enumerate_page(other, Some(other_cursor), &mut page),
            Ok((1, None))
        );
        assert_eq!(page, [(name("z"), last)]);

        let replacement = model
            .create(root, name("child"), StorageObjectKind::Directory)
            .unwrap();
        assert_eq!(Ok(replacement), next_id);
        assert_ne!(replacement, child);
        assert_eq!(model.directory_index(replacement), Ok(old_slot));
        assert_eq!(
            model.inspect(root, name("child"), Some(child)),
            Err(GigaFsModelError::StaleObject)
        );
        assert_eq!(
            model.inspect(child, name("leaf"), None),
            Err(DirectoryError::WrongDirectory.into())
        );
        assert_eq!(
            model.enumerate(child, &mut page),
            Err(DirectoryError::WrongDirectory.into())
        );
        assert_eq!(model.enumerate(replacement, &mut page), Ok(0));
    }

    #[test]
    fn ancestry_probe_counts_and_results_match_the_previous_walk() {
        fn previous<const N: usize>(
            model: &GigaFsNestedModel<16, N>,
            moved: StorageObjectId,
            mut ancestor: StorageObjectId,
        ) -> (Result<(), DirectoryError>, (usize, usize)) {
            let mut counts = (0, 0);
            for _ in 0..16 {
                if ancestor == moved {
                    return (Err(DirectoryError::InvalidState), counts);
                }
                if ancestor == model.root() {
                    return (Ok(()), counts);
                }
                let parent = model.directories.iter().find_map(|slot| {
                    counts.0 += 1;
                    let directory = slot.as_ref()?;
                    directory
                        .entries
                        .iter()
                        .flatten()
                        .any(|entry| {
                            counts.1 += 1;
                            entry.kind() == StorageObjectKind::Directory
                                && entry.object() == ancestor
                        })
                        .then(|| directory.object())
                });
                let Some(parent) = parent else {
                    break;
                };
                ancestor = parent;
            }
            (Err(DirectoryError::InvalidState), counts)
        }

        fn compare<const N: usize>(
            model: &GigaFsNestedModel<16, N>,
            moved: StorageObjectId,
            target: StorageObjectId,
        ) -> ((usize, usize), (usize, usize)) {
            let (expected, former) = previous(model, moved, target);
            let mut current = (0, 0);
            let result = model.scan_move_ancestry(moved, target, |entry| {
                if entry {
                    current.1 += 1;
                } else {
                    current.0 += 1;
                }
            });
            assert_eq!(result, expected);
            (former, current)
        }

        let mut deep = GigaFsNestedModel::<16, 4>::new(volume()).unwrap();
        let root = deep.root();
        let sibling = deep
            .create(root, name("sibling"), StorageObjectKind::Directory)
            .unwrap();
        let mut branch = deep
            .create(root, name("branch"), StorageObjectKind::Directory)
            .unwrap();
        let head = branch;
        for _ in 0..13 {
            branch = deep
                .create(branch, name("child"), StorageObjectKind::Directory)
                .unwrap();
        }
        assert_eq!(compare(&deep, sibling, root), ((0, 0), (0, 0)));
        assert_eq!(compare(&deep, sibling, branch), ((118, 119), (16, 15)));
        assert_eq!(compare(&deep, head, branch), ((117, 117), (16, 15)));
        for local in 1..=16 {
            let parent = StorageObjectId::new(volume(), local).unwrap();
            for label in ["a", "b", "c", "d"] {
                if deep.directory(parent).unwrap().len() < 4 {
                    deep.create(parent, name(label), StorageObjectKind::File)
                        .unwrap();
                }
            }
        }
        assert_eq!(compare(&deep, sibling, branch), ((118, 431), (16, 64)));
        for moved in 1..=16 {
            for target in 1..=16 {
                compare(
                    &deep,
                    StorageObjectId::new(volume(), moved).unwrap(),
                    StorageObjectId::new(volume(), target).unwrap(),
                );
            }
        }

        let mut wide = GigaFsNestedModel::<16, 16>::new(volume()).unwrap();
        let root = wide.root();
        let labels = [
            "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o",
        ];
        for label in labels {
            wide.create(root, name(label), StorageObjectKind::Directory)
                .unwrap();
        }
        let first = wide.lookup(root, name("a")).unwrap();
        let last = wide.lookup(root, name("o")).unwrap();
        assert_eq!(compare(&wide, first, last), ((1, 15), (16, 15)));
        assert_eq!(compare(&wide, first, first), ((0, 0), (0, 0)));
    }

    #[test]
    fn inventory_tracks_both_parents_after_a_populated_directory_move() {
        let mut model = GigaFsNestedModel::<5, 2>::new(volume()).unwrap();
        let root = model.root();
        let directory = StorageObjectKind::Directory;
        let file = StorageObjectKind::File;
        let source = model.create(root, name("source"), directory).unwrap();
        let destination = model.create(root, name("destination"), directory).unwrap();
        let branch = model.create(source, name("branch"), directory).unwrap();
        let sibling = model.create(source, name("sibling"), directory).unwrap();
        model.create(branch, name("leaf"), file).unwrap();
        model.create(sibling, name("stays"), file).unwrap();
        model.create(destination, name("local"), file).unwrap();

        let counts = |directories, files| GigaFsDepthCounts { directories, files };
        let sentinel = counts(99, 99);
        let read = |model: &GigaFsNestedModel<5, 2>, parent| {
            let mut rows = [sentinel; 3];
            let result = model.inventory(parent, &mut rows);
            (result, rows)
        };
        let written = GigaFsInventory::Written;
        assert_eq!(read(&model, source), (Ok(written(2)), [counts(2, 0), counts(0, 2), sentinel]));
        assert_eq!(read(&model, destination), (Ok(written(1)), [counts(0, 1), sentinel, sentinel]));
        let sibling_before = read(&model, sibling);
        assert_eq!(sibling_before, (Ok(written(1)), [counts(0, 1), sentinel, sentinel]));

        model
            .move_directory(source, name("branch"), branch, destination, name("branch"))
            .unwrap();

        assert_eq!(read(&model, source), (Ok(written(2)), [counts(1, 0), counts(0, 1), sentinel]));
        assert_eq!(read(&model, destination), (Ok(written(2)), [counts(1, 1), counts(0, 1), sentinel]));
        assert_eq!(read(&model, sibling), sibling_before);
    }

    #[test]
    fn inventory_tracks_relative_depth_through_moves_and_retirement() {
        let mut model = GigaFsNestedModel::<4, 2>::new(volume()).unwrap();
        let root = model.root();
        let branch = model
            .create(root, name("branch"), StorageObjectKind::Directory)
            .unwrap();
        let target = model
            .create(root, name("target"), StorageObjectKind::Directory)
            .unwrap();
        let inner = model
            .create(branch, name("inner"), StorageObjectKind::Directory)
            .unwrap();
        assert_eq!(
            model.create(inner, name("extra"), StorageObjectKind::Directory),
            Err(DirectoryError::Capacity.into())
        );
        let file = model
            .create(inner, name("file"), StorageObjectKind::File)
            .unwrap();
        let sentinel = GigaFsDepthCounts {
            directories: 99,
            files: 99,
        };
        let mut rows = [sentinel; 5];
        let directory = GigaFsDepthCounts {
            directories: 1,
            files: 0,
        };
        let leaf = GigaFsDepthCounts {
            directories: 0,
            files: 1,
        };
        let pair = GigaFsDepthCounts {
            directories: 2,
            files: 0,
        };

        assert_eq!(
            model.inventory(target, &mut []),
            Ok(GigaFsInventory::Written(0))
        );
        assert_eq!(
            model.inventory(root, &mut rows[..2]),
            Ok(GigaFsInventory::Needed(3))
        );
        assert_eq!(rows, [sentinel; 5]);
        assert_eq!(
            model.inventory(root, &mut rows),
            Ok(GigaFsInventory::Written(3))
        );
        assert_eq!(rows, [pair, directory, leaf, sentinel, sentinel]);

        model
            .move_directory(root, name("branch"), branch, target, name("moved"))
            .unwrap();
        assert_eq!(
            model.inventory(root, &mut rows),
            Ok(GigaFsInventory::Written(4))
        );
        assert_eq!(rows, [directory, directory, directory, leaf, sentinel]);
        assert_eq!(
            model.inventory(branch, &mut rows),
            Ok(GigaFsInventory::Written(2))
        );
        assert_eq!(rows[..2], [directory, leaf]);

        model.remove_empty_file(inner, name("file"), file).unwrap();
        model
            .retire_empty_directory(branch, name("inner"), inner)
            .unwrap();
        rows.fill(sentinel);
        assert_eq!(
            model.inventory(inner, &mut rows),
            Err(DirectoryError::WrongDirectory.into())
        );
        assert_eq!(
            model.inventory(file, &mut rows),
            Err(DirectoryError::WrongDirectory.into())
        );
        assert_eq!(rows, [sentinel; 5]);
        assert_eq!(
            model.inventory(branch, &mut rows),
            Ok(GigaFsInventory::Written(0))
        );
        assert_eq!(rows, [sentinel; 5]);
        assert_eq!(
            model.inventory(root, &mut rows),
            Ok(GigaFsInventory::Written(2))
        );
        assert_eq!(rows, [directory, directory, sentinel, sentinel, sentinel]);
    }

    #[test]
    fn inventory_retries_into_exact_capacity_after_short_output() {
        let mut model = GigaFsNestedModel::<2, 2>::new(volume()).unwrap();
        let root = model.root();
        let child = model.create(root, name("child"), StorageObjectKind::Directory).unwrap();
        model.create(root, name("first"), StorageObjectKind::File).unwrap();
        model.create(child, name("second"), StorageObjectKind::File).unwrap();

        let sentinel = GigaFsDepthCounts { directories: 91, files: 92 };
        let mut rows = [sentinel; 3];
        let Ok(GigaFsInventory::Needed(needed)) = model.inventory(root, &mut rows[..1]) else {
            panic!("expected the required depth count");
        };
        assert_eq!(needed, 2);
        assert_eq!(rows, [sentinel; 3]);
        assert_eq!(
            model.inventory(root, &mut rows[..needed]),
            Ok(GigaFsInventory::Written(needed))
        );
        assert_eq!(
            rows,
            [
                GigaFsDepthCounts { directories: 1, files: 1 },
                GigaFsDepthCounts { directories: 0, files: 1 },
                sentinel,
            ]
        );
    }

    #[test]
    fn inventory_visits_full_wide_and_deep_models_and_reused_slots() {
        let mut wide = GigaFsNestedModel::<8, 7>::new(volume()).unwrap();
        let root = wide.root();
        for label in ["a", "b", "c", "d", "e", "f", "g"] {
            wide.create(root, name(label), StorageObjectKind::Directory)
                .unwrap();
        }
        let sentinel = GigaFsDepthCounts {
            directories: 99,
            files: 99,
        };
        let mut rows = [sentinel; 8];
        assert_eq!(
            wide.inventory(root, &mut []),
            Ok(GigaFsInventory::Needed(1))
        );
        assert_eq!(
            wide.inventory(root, &mut rows),
            Ok(GigaFsInventory::Written(1))
        );
        assert_eq!(
            rows[0],
            GigaFsDepthCounts {
                directories: 7,
                files: 0
            }
        );
        assert_eq!(rows[1..], [sentinel; 7]);

        let mut deep = GigaFsNestedModel::<8, 2>::new(VolumeId::new([8; 16]).unwrap()).unwrap();
        let root = deep.root();
        let mut parent = root;
        let mut leaf = root;
        for _ in 0..7 {
            parent = leaf;
            leaf = deep
                .create(parent, name("child"), StorageObjectKind::Directory)
                .unwrap();
        }
        rows.fill(sentinel);
        assert_eq!(
            deep.inventory(root, &mut rows[..6]),
            Ok(GigaFsInventory::Needed(7))
        );
        assert_eq!(rows, [sentinel; 8]);
        assert_eq!(
            deep.inventory(root, &mut rows),
            Ok(GigaFsInventory::Written(7))
        );
        let single = GigaFsDepthCounts {
            directories: 1,
            files: 0,
        };
        assert_eq!(rows[..7], [single; 7]);
        assert_eq!(rows[7], sentinel);

        let slot = deep.directory_index(leaf).unwrap();
        deep.retire_empty_directory(parent, name("child"), leaf)
            .unwrap();
        let fresh = deep
            .create(root, name("new"), StorageObjectKind::Directory)
            .unwrap();
        assert_ne!(fresh, leaf);
        assert_eq!(deep.directory_index(fresh), Ok(slot));
        rows.fill(sentinel);
        assert_eq!(
            deep.inventory(leaf, &mut rows),
            Err(DirectoryError::WrongDirectory.into())
        );
        assert_eq!(rows, [sentinel; 8]);
        assert_eq!(
            deep.inventory(root, &mut rows),
            Ok(GigaFsInventory::Written(6))
        );
        assert_eq!(
            rows[0],
            GigaFsDepthCounts {
                directories: 2,
                files: 0
            }
        );
        assert_eq!(rows[1..6], [single; 5]);
        assert_eq!(rows[6..], [sentinel; 2]);
    }
}
