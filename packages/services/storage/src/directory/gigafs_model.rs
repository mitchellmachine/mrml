use super::{DirectoryError, DirectoryState, StorageObjectAllocator};
use crate::{DirectoryEntry, StorageName, StorageObjectId, StorageObjectKind, VolumeId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GigaFsModelError {
    Directory(DirectoryError),
    StaleObject,
    StaleCursor,
}

impl From<DirectoryError> for GigaFsModelError {
    fn from(error: DirectoryError) -> Self {
        Self::Directory(error)
    }
}

/// Continuation within one unchanged synthetic namespace lifetime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GigaFsPageCursor {
    parent: StorageObjectId,
    generation: u64,
    last_name: StorageName,
}

/// A single-root, fixed-capacity namespace that owns only its private memory.
///
/// One owner supplies a distinct volume ID for each model lifetime. IDs
/// identify entries within that lifetime and confer no access to Storage
/// service resources. The model has no backing store or provider connection.
pub struct GigaFsModel<const N: usize> {
    root: DirectoryState<N>,
    allocator: StorageObjectAllocator,
}

impl<const N: usize> GigaFsModel<N> {
    pub fn new(volume: VolumeId) -> Result<Self, GigaFsModelError> {
        let root = StorageObjectId::new(volume, 1).map_err(|_| DirectoryError::InvalidState)?;
        Ok(Self {
            root: DirectoryState::new(root, 1, &[])?,
            allocator: StorageObjectAllocator::new(volume, 2)?,
        })
    }

    pub const fn len(&self) -> usize {
        self.root.len()
    }

    pub const fn is_empty(&self) -> bool {
        self.root.is_empty()
    }

    pub fn lookup(&self, name: StorageName) -> Option<StorageObjectId> {
        let index = self.root.find_name(name)?;
        self.root.entry(index).map(DirectoryEntry::object)
    }

    /// Copies the live entries in ascending, bytewise UTF-8 name order.
    ///
    /// Returns the number written and leaves the unused tail intact. If the
    /// output cannot hold every live entry, returns `DirectoryError::Capacity`
    /// without writing anything.
    pub fn enumerate(
        &self,
        output: &mut [(StorageName, StorageObjectId)],
    ) -> Result<usize, GigaFsModelError> {
        self.root.enumerate_live(output)
    }
    /// Copies the next page in ascending, bytewise UTF-8 name order.
    ///
    /// Pass `None` to start. The result gives the written prefix length and a
    /// continuation only when more entries remain. A zero-length buffer is
    /// accepted for an empty namespace. All errors leave the output intact.
    /// Successful mutations invalidate outstanding continuations.
    pub fn enumerate_page(
        &self,
        cursor: Option<GigaFsPageCursor>,
        output: &mut [(StorageName, StorageObjectId)],
    ) -> Result<(usize, Option<GigaFsPageCursor>), GigaFsModelError> {
        self.root.enumerate_live_page(cursor, output)
    }

    /// Creates an empty file entry. Capacity counts live entries in the root.
    pub fn create(&mut self, name: StorageName) -> Result<StorageObjectId, GigaFsModelError> {
        let object = self.allocator.peek()?;
        let slot = self.root.preflight_insert(name, object)?;
        self.root.next_generation()?;
        let entry = DirectoryEntry::new(name, object, StorageObjectKind::File, 1)
            .map_err(|_| DirectoryError::InvalidState)?;
        self.allocator.consume()?;
        self.root.insert_preflighted(slot, entry);
        Ok(object)
    }

    /// Renames an exact entry and refuses to replace an occupied name.
    pub fn rename(
        &mut self,
        old_name: StorageName,
        expected: StorageObjectId,
        new_name: StorageName,
    ) -> Result<(), GigaFsModelError> {
        let index = self.exact_entry(old_name, expected)?;
        self.root.rename_at(index, new_name)?;
        Ok(())
    }

    /// Removes an exact entry. The namespace slot can be used again.
    pub fn remove(
        &mut self,
        name: StorageName,
        expected: StorageObjectId,
    ) -> Result<(), GigaFsModelError> {
        let index = self.exact_entry(name, expected)?;
        self.root.remove_and_advance(index)?;
        Ok(())
    }

    fn exact_entry(
        &self,
        name: StorageName,
        expected: StorageObjectId,
    ) -> Result<usize, GigaFsModelError> {
        if expected.volume() != self.root.object().volume() {
            return Err(DirectoryError::WrongVolume.into());
        }
        let index = self.root.find_name(name).ok_or(DirectoryError::NotFound)?;
        if self.root.entry(index).map(DirectoryEntry::object) != Some(expected) {
            return Err(GigaFsModelError::StaleObject);
        }
        Ok(index)
    }
}

impl<const N: usize> DirectoryState<N> {
    /// Copies the live entries in ascending, bytewise UTF-8 name order.
    ///
    /// Returns the number written and leaves the unused tail intact. If the
    /// output cannot hold every live entry, returns `DirectoryError::Capacity`
    /// without writing anything.
    pub(super) fn enumerate_live(
        &self,
        output: &mut [(StorageName, StorageObjectId)],
    ) -> Result<usize, GigaFsModelError> {
        self.enumerate_live_as(output, |entry| (entry.name(), entry.object()), |row| row.0)
    }

    pub(super) fn enumerate_live_as<T>(
        &self,
        output: &mut [T],
        project: impl Fn(&DirectoryEntry) -> T,
        name: impl Fn(&T) -> StorageName,
    ) -> Result<usize, GigaFsModelError> {
        let count = self.len();
        let entries = output.get_mut(..count).ok_or(DirectoryError::Capacity)?;
        for (slot, entry) in entries.iter_mut().zip(self.entries.iter().flatten()) {
            *slot = project(entry);
        }
        entries.sort_unstable_by(|left, right| name(left).as_str().cmp(name(right).as_str()));
        Ok(count)
    }
    /// Copies the next page in ascending, bytewise UTF-8 name order.
    ///
    /// Pass `None` to start. The result gives the written prefix length and a
    /// continuation only when more entries remain. A zero-length buffer is
    /// accepted for an empty namespace. All errors leave the output intact.
    /// Successful mutations invalidate outstanding continuations.
    pub(super) fn enumerate_live_page(
        &self,
        cursor: Option<GigaFsPageCursor>,
        output: &mut [(StorageName, StorageObjectId)],
    ) -> Result<(usize, Option<GigaFsPageCursor>), GigaFsModelError> {
        self.enumerate_live_page_as(cursor, output, |entry| (entry.name(), entry.object()))
    }

    pub(super) fn enumerate_live_page_as<T>(
        &self,
        cursor: Option<GigaFsPageCursor>,
        output: &mut [T],
        project: impl Fn(&DirectoryEntry) -> T,
    ) -> Result<(usize, Option<GigaFsPageCursor>), GigaFsModelError> {
        let parent = self.object();
        let generation = self.generation();
        if let Some(cursor) = cursor {
            if cursor.parent.volume() != parent.volume() {
                return Err(DirectoryError::WrongVolume.into());
            }
            if cursor.parent != parent {
                return Err(DirectoryError::WrongDirectory.into());
            }
            if cursor.generation != generation {
                return Err(GigaFsModelError::StaleCursor);
            }
        }
        if output.is_empty() && !self.is_empty() {
            return Err(DirectoryError::Capacity.into());
        }

        let mut candidates = [None; N];
        let count = self.collect_page_candidates(
            cursor.map(|cursor| cursor.last_name),
            &mut candidates,
            || {},
        );
        let written = count.min(output.len());
        let mut last_name = None;
        for (slot, entry) in output[..written]
            .iter_mut()
            .zip(candidates[..written].iter().flatten())
        {
            *slot = project(entry);
            last_name = Some(entry.name());
        }
        let continuation = last_name.filter(|_| written < count).map(|last_name| {
            GigaFsPageCursor {
                parent,
                generation,
                last_name,
            }
        });
        Ok((written, continuation))
    }

    pub(super) fn collect_page_candidates<'a>(
        &'a self,
        after: Option<StorageName>,
        candidates: &mut [Option<&'a DirectoryEntry>; N],
        mut probe: impl FnMut(),
    ) -> usize {
        let mut count = 0;
        for slot in &self.entries[..self.len()] {
            probe();
            if let Some(entry) = slot {
                if after.is_none_or(|last| entry.name().as_str() > last.as_str()) {
                    candidates[count] = Some(entry);
                    count += 1;
                }
            }
        }
        candidates[..count].sort_unstable_by(|left, right| {
            let left = left.expect("populated page candidate").name();
            let right = right.expect("populated page candidate").name();
            left.as_str().cmp(right.as_str())
        });
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(value: &str) -> StorageName {
        StorageName::new(value).unwrap()
    }

    #[test]
    fn paged_listing_collects_each_live_slot_once() {
        let mut model = GigaFsModel::<16>::new(VolumeId::new([23; 16]).unwrap()).unwrap();
        let mut candidates = [None; 16];
        let mut probes = 0;
        assert_eq!(model.root.collect_page_candidates(None, &mut candidates, || probes += 1), 0);
        assert_eq!(probes, 0);
        model.create(name("z")).unwrap();
        let mut candidates = [None; 16];
        let mut probes = 0;
        assert_eq!(model.root.collect_page_candidates(None, &mut candidates, || probes += 1), 1);
        assert_eq!(probes, 1);
        for label in ["y", "x", "w", "v", "u", "t", "s"] {
            model.create(name(label)).unwrap();
        }
        let mut candidates = [None; 16];
        let mut probes = 0;
        assert_eq!(
            model.root.collect_page_candidates(Some(name("t")), &mut candidates, || probes += 1),
            6
        );
        assert_eq!(probes, 8);
        assert_eq!(
            core::array::from_fn(|index| candidates[index].unwrap().name()),
            [name("u"), name("v"), name("w"), name("x"), name("y"), name("z")]
        );
    }

    #[test]
    fn rename_preserves_identity_at_capacity() {
        let volume = VolumeId::new([1; 16]).unwrap();
        let mut model = GigaFsModel::<2>::new(volume).unwrap();
        let original = model.create(name("draft")).unwrap();
        let other = model.create(name("Draft")).unwrap();

        assert_eq!(original, StorageObjectId::new(volume, 2).unwrap());
        assert_eq!(other, StorageObjectId::new(volume, 3).unwrap());
        assert_eq!(model.rename(name("draft"), original, name("final")), Ok(()));
        assert_eq!(model.lookup(name("draft")), None);
        assert_eq!(model.lookup(name("final")), Some(original));
        assert_eq!(model.lookup(name("Draft")), Some(other));
        assert_eq!(model.len(), 2);
    }

    #[test]
    fn refusals_preserve_names_capacity_and_next_identity() {
        let volume = VolumeId::new([2; 16]).unwrap();
        let mut model = GigaFsModel::<2>::new(volume).unwrap();
        let a = model.create(name("a")).unwrap();
        let b = model.create(name("b")).unwrap();
        let foreign = StorageObjectId::new(VolumeId::new([3; 16]).unwrap(), a.local()).unwrap();

        assert_eq!(
            model.create(name("a")),
            Err(DirectoryError::AlreadyExists.into())
        );
        assert_eq!(
            model.create(name("c")),
            Err(DirectoryError::Capacity.into())
        );
        assert_eq!(
            model.rename(name("a"), a, name("b")),
            Err(DirectoryError::AlreadyExists.into())
        );
        assert_eq!(
            model.rename(name("a"), foreign, name("c")),
            Err(DirectoryError::WrongVolume.into())
        );
        assert_eq!(
            model.remove(name("a"), foreign),
            Err(DirectoryError::WrongVolume.into())
        );
        assert_eq!(model.lookup(name("a")), Some(a));
        assert_eq!(model.lookup(name("b")), Some(b));
        assert_eq!(model.lookup(name("c")), None);
        assert_eq!(model.len(), 2);

        model.remove(name("a"), a).unwrap();
        assert_eq!(
            model.remove(name("a"), a),
            Err(DirectoryError::NotFound.into())
        );
        let replacement = model.create(name("a")).unwrap();
        assert_eq!(replacement, StorageObjectId::new(volume, 4).unwrap());
        assert_eq!(
            model.rename(name("a"), a, name("c")),
            Err(GigaFsModelError::StaleObject)
        );
        assert_eq!(
            model.remove(name("a"), a),
            Err(GigaFsModelError::StaleObject)
        );
        assert_eq!(model.lookup(name("a")), Some(replacement));
        assert_eq!(model.lookup(name("b")), Some(b));
        assert_eq!(model.lookup(name("c")), None);
        assert_eq!(model.len(), 2);
    }

    #[test]
    fn enumeration_orders_live_names_and_reports_current_identities() {
        let volume = VolumeId::new([5; 16]).unwrap();
        let mut model = GigaFsModel::<4>::new(volume).unwrap();
        let lower = model.create(name("a")).unwrap();
        let upper = model.create(name("A")).unwrap();
        let accented = model.create(name("é")).unwrap();
        let long = model.create(name("aa")).unwrap();
        let untouched = (name("sentinel"), lower);
        let mut output = [untouched; 5];

        assert_eq!(model.enumerate(&mut output), Ok(4));
        assert_eq!(
            output,
            [
                (name("A"), upper),
                (name("a"), lower),
                (name("aa"), long),
                (name("é"), accented),
                untouched,
            ]
        );

        model.rename(name("é"), accented, name("0")).unwrap();
        model.remove(name("A"), upper).unwrap();
        assert_eq!(model.enumerate(&mut output[..4]), Ok(3));
        assert_eq!(
            output[..3],
            [
                (name("0"), accented),
                (name("a"), lower),
                (name("aa"), long)
            ]
        );
        let replacement = model.create(name("A")).unwrap();
        assert_ne!(replacement, upper);
        assert_eq!(model.enumerate(&mut output[..4]), Ok(4));
        assert_eq!(
            output[..4],
            [
                (name("0"), accented),
                (name("A"), replacement),
                (name("a"), lower),
                (name("aa"), long),
            ]
        );
    }

    #[test]
    fn enumeration_refuses_short_output_without_writing() {
        let volume = VolumeId::new([6; 16]).unwrap();
        let mut model = GigaFsModel::<2>::new(volume).unwrap();
        let first = model.create(name("z")).unwrap();
        model.create(name("a")).unwrap();
        let untouched = (name("sentinel"), first);
        let mut output = [untouched];

        assert_eq!(
            model.enumerate(&mut output),
            Err(DirectoryError::Capacity.into())
        );
        assert_eq!(output, [untouched]);
        assert_eq!(
            model.enumerate(&mut []),
            Err(DirectoryError::Capacity.into())
        );
    }
    #[test]
    fn pages_follow_whole_list_order_and_finish_with_an_untouched_tail() {
        let mut model = GigaFsModel::<5>::new(VolumeId::new([7; 16]).unwrap()).unwrap();
        let accented = model.create(name("é")).unwrap();
        let lower = model.create(name("a")).unwrap();
        let upper = model.create(name("A")).unwrap();
        let longer = model.create(name("aa")).unwrap();
        let sentinel = (name("sentinel"), lower);
        let mut page = [sentinel; 3];
        let (count, cursor) = model.enumerate_page(None, &mut page[..1]).unwrap();
        assert_eq!(count, 1);
        assert_eq!(page, [(name("A"), upper), sentinel, sentinel]);
        let first = cursor.unwrap();

        let (count, cursor) = model.enumerate_page(Some(first), &mut page[..2]).unwrap();
        assert_eq!(count, 2);
        assert_eq!(page, [(name("a"), lower), (name("aa"), longer), sentinel]);
        let second = cursor.unwrap();

        page.fill(sentinel);
        assert_eq!(model.enumerate_page(Some(second), &mut page), Ok((1, None)));
        assert_eq!(page, [(name("é"), accented), sentinel, sentinel]);
        assert_eq!(
            model.enumerate_page(Some(second), &mut page[..1]),
            Ok((1, None))
        );

        let mut whole = [sentinel; 4];
        assert_eq!(model.enumerate(&mut whole), Ok(4));
        assert_eq!(
            whole,
            [
                (name("A"), upper),
                (name("a"), lower),
                (name("aa"), longer),
                (name("é"), accented)
            ]
        );
    }

    #[test]
    fn stale_and_foreign_pages_refuse_without_writing() {
        let mut model = GigaFsModel::<3>::new(VolumeId::new([8; 16]).unwrap()).unwrap();
        let mut foreign = GigaFsModel::<3>::new(VolumeId::new([9; 16]).unwrap()).unwrap();
        let a = model.create(name("a")).unwrap();
        let b = model.create(name("b")).unwrap();
        foreign.create(name("a")).unwrap();
        foreign.create(name("b")).unwrap();
        let untouched = (name("sentinel"), b);
        let mut page = [untouched];
        let cursor = model.enumerate_page(None, &mut page).unwrap().1.unwrap();

        page.fill(untouched);
        assert_eq!(
            foreign.enumerate_page(Some(cursor), &mut page),
            Err(DirectoryError::WrongVolume.into())
        );
        assert_eq!(page, [untouched]);
        assert_eq!(
            model.enumerate_page(Some(cursor), &mut []),
            Err(DirectoryError::Capacity.into())
        );

        assert_eq!(
            model.rename(name("a"), a, name("b")),
            Err(DirectoryError::AlreadyExists.into())
        );
        assert_eq!(model.enumerate_page(Some(cursor), &mut page), Ok((1, None)));
        assert_eq!(page, [(name("b"), b)]);

        model.rename(name("a"), a, name("c")).unwrap();
        page.fill(untouched);
        assert_eq!(
            model.enumerate_page(Some(cursor), &mut page),
            Err(GigaFsModelError::StaleCursor)
        );
        assert_eq!(page, [untouched]);

        let cursor = model.enumerate_page(None, &mut page).unwrap().1.unwrap();
        model.remove(name("b"), b).unwrap();
        page.fill(untouched);
        assert_eq!(
            model.enumerate_page(Some(cursor), &mut page),
            Err(GigaFsModelError::StaleCursor)
        );
        assert_eq!(page, [untouched]);

        let replacement = model.create(name("b")).unwrap();
        assert_ne!(replacement, b);
        let cursor = model.enumerate_page(None, &mut page).unwrap().1.unwrap();
        assert_eq!(page, [(name("b"), replacement)]);
        model.create(name("d")).unwrap();
        page.fill(untouched);
        assert_eq!(
            model.enumerate_page(Some(cursor), &mut page),
            Err(GigaFsModelError::StaleCursor)
        );
        assert_eq!(page, [untouched]);
    }

    #[test]
    fn zero_capacity_refuses_create() {
        let volume = VolumeId::new([4; 16]).unwrap();
        let mut model = GigaFsModel::<0>::new(volume).unwrap();

        assert_eq!(
            model.create(name("a")),
            Err(DirectoryError::Capacity.into())
        );
        assert_eq!(model.lookup(name("a")), None);
        assert!(model.is_empty());
        assert_eq!(model.enumerate(&mut []), Ok(0));
        assert_eq!(model.enumerate_page(None, &mut []), Ok((0, None)));
    }
}
