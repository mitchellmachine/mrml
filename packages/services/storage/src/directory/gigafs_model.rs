use super::{DirectoryError, DirectoryState, StorageObjectAllocator};
use crate::{DirectoryEntry, StorageName, StorageObjectId, StorageObjectKind, VolumeId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GigaFsModelError {
    Directory(DirectoryError),
    StaleObject,
}

impl From<DirectoryError> for GigaFsModelError {
    fn from(error: DirectoryError) -> Self {
        Self::Directory(error)
    }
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
        let count = self.root.len();
        let entries = output.get_mut(..count).ok_or(DirectoryError::Capacity)?;
        for (slot, entry) in entries.iter_mut().zip(self.root.entries.iter().flatten()) {
            *slot = (entry.name(), entry.object());
        }
        entries.sort_unstable_by(|left, right| left.0.as_str().cmp(right.0.as_str()));
        Ok(count)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn name(value: &str) -> StorageName {
        StorageName::new(value).unwrap()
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
    }
}
