//! Prelaunch join of an active signed member and the original Storage open.
//! The loan borrows both owners. It does not create a READ grant or admit a guest.

use super::{
    Capability, CapabilitySpace, DeploymentError, DeploymentService, PreparedApplicationMember,
    Rights, SelectedApplicationMember, VerifiedArtifact,
};
use mrml_crypto::Sha3_512;
use mrml_kernel::MAX_APPLICATION_IMAGE_BYTES;
use mrml_storage::{
    ApplicationFileReadError, CheckedOpenedFileSnapshot, FileReadBackend, RetainedFileVersion,
    MAX_APPLICATION_FILE_READ,
};

#[derive(Debug, Eq, PartialEq)]
pub enum ApplicationImageLoanError<E> {
    MissingImport,
    Member(DeploymentError),
    File(ApplicationFileReadError<E>),
    InvalidLength,
    WrongContent,
    ChangedVersion,
}

struct ScrubbedBuffer<'a>(Option<&'a mut [u8]>);

/// Selection inputs from the current Deployment owner. Constructing this
/// request supplies no authority; preparation checks the original capability,
/// active release and verified artifact before reading Storage.
pub struct ApplicationMemberRequest<'a, const CAPS: usize> {
    capabilities: &'a CapabilitySpace<CAPS>,
    inspect: Capability,
    release_bytes: &'a [u8],
    package_id: &'a str,
    artifact: &'a VerifiedArtifact,
}

impl<'a, const CAPS: usize> ApplicationMemberRequest<'a, CAPS> {
    pub const fn new(
        capabilities: &'a CapabilitySpace<CAPS>,
        inspect: Capability,
        release_bytes: &'a [u8],
        package_id: &'a str,
        artifact: &'a VerifiedArtifact,
    ) -> Self {
        Self {
            capabilities,
            inspect,
            release_bytes,
            package_id,
            artifact,
        }
    }
}

impl Drop for ScrubbedBuffer<'_> {
    fn drop(&mut self) {
        if let Some(bytes) = self.0.as_deref_mut() {
            bytes.fill(0);
        }
    }
}

/// A verified member and exact retained file bytes held together before
/// admission. Sealing rechecks the original Deployment and Storage owners.
pub struct PreparedApplicationImageLoan<
    'a,
    B,
    const OPENS: usize,
    const AUTHORITIES: usize,
    const EXTENTS: usize,
> {
    member: PreparedApplicationMember<'a>,
    file: CheckedOpenedFileSnapshot<'a, B, OPENS, AUTHORITIES, EXTENTS>,
    version: RetainedFileVersion,
    bytes: ScrubbedBuffer<'a>,
    length: usize,
}

/// An immutable byte view whose lifetime retains the original READ owner,
/// active signed release and exact file version. It is not a launch permit.
pub struct ApplicationImageLoan<
    'a,
    B,
    const CANDIDATES: usize,
    const CAPS: usize,
    const OPENS: usize,
    const AUTHORITIES: usize,
    const EXTENTS: usize,
> {
    service: &'a DeploymentService<CANDIDATES>,
    capabilities: &'a CapabilitySpace<CAPS>,
    inspect: Capability,
    selected: SelectedApplicationMember<'a>,
    file: CheckedOpenedFileSnapshot<'a, B, OPENS, AUTHORITIES, EXTENTS>,
    version: RetainedFileVersion,
    bytes: &'a mut [u8],
    length: usize,
}

/// One installation-side owner slot. A successful import keeps the original
/// signed selection, Storage open, retained file and backing together. Later
/// observations cannot install a replacement snapshot, even with equal bytes.
/// This is an in-memory owner transition, not native installation or admission.
pub struct ApplicationImageInstallation<
    'a,
    B,
    const CANDIDATES: usize,
    const CAPS: usize,
    const OPENS: usize,
    const AUTHORITIES: usize,
    const EXTENTS: usize,
> {
    loan: Option<ApplicationImageLoan<'a, B, CANDIDATES, CAPS, OPENS, AUTHORITIES, EXTENTS>>,
}

impl<
        'a,
        B: FileReadBackend,
        const CANDIDATES: usize,
        const CAPS: usize,
        const OPENS: usize,
        const AUTHORITIES: usize,
        const EXTENTS: usize,
    > ApplicationImageInstallation<'a, B, CANDIDATES, CAPS, OPENS, AUTHORITIES, EXTENTS>
{
    pub const fn empty() -> Self {
        Self { loan: None }
    }

    /// Accepts only a previously checked, sealed loan. The caller performs
    /// fallible preparation while it still owns the original backing. An
    /// occupied slot returns the entire unaccepted loan to that caller.
    pub fn import_once(
        &mut self,
        loan: ApplicationImageLoan<'a, B, CANDIDATES, CAPS, OPENS, AUTHORITIES, EXTENTS>,
    ) -> Result<(), ApplicationImageLoan<'a, B, CANDIDATES, CAPS, OPENS, AUTHORITIES, EXTENTS>>
    {
        if self.loan.is_some() {
            return Err(loan);
        }
        self.loan = Some(loan);
        Ok(())
    }

    /// No slice escapes the checked observation. Copying it would create a
    /// separate value that cannot be revoked; callers must not treat that
    /// copy as an owner or a later authorization.
    pub fn with_image<R>(
        &self,
        visitor: impl for<'view> FnOnce(&'view [u8], RetainedFileVersion) -> R,
    ) -> Result<R, ApplicationImageLoanError<B::Error>> {
        let loan = self
            .loan
            .as_ref()
            .ok_or(ApplicationImageLoanError::MissingImport)?;
        loan.with_bytes(|bytes| visitor(bytes, loan.version()))
    }
}

impl<const CANDIDATES: usize> DeploymentService<CANDIDATES> {
    /// Reads through the retained Storage open and binds those exact bytes to
    /// an already verified member of this active signed release. File identity
    /// and COW generation are obtained only from the borrowed Storage owner.
    pub fn prepare_application_image_loan<
        'a,
        B: FileReadBackend,
        const CAPS: usize,
        const OPENS: usize,
        const AUTHORITIES: usize,
        const EXTENTS: usize,
    >(
        &self,
        request: ApplicationMemberRequest<'a, CAPS>,
        mut file: CheckedOpenedFileSnapshot<'a, B, OPENS, AUTHORITIES, EXTENTS>,
        output: &'a mut [u8],
    ) -> Result<
        PreparedApplicationImageLoan<'a, B, OPENS, AUTHORITIES, EXTENTS>,
        ApplicationImageLoanError<B::Error>,
    > {
        output.fill(0);
        let member = self
            .begin_application_member(
                request.capabilities,
                request.inspect,
                request.release_bytes,
                request.package_id,
                request.artifact,
            )
            .map_err(ApplicationImageLoanError::Member)?;
        let version = file.version().map_err(ApplicationImageLoanError::File)?;
        let length = usize::try_from(version.length())
            .map_err(|_| ApplicationImageLoanError::InvalidLength)?;
        if length == 0 || length > MAX_APPLICATION_IMAGE_BYTES as usize || length > output.len() {
            return Err(ApplicationImageLoanError::InvalidLength);
        }
        let mut offset = 0;
        while offset < length {
            let end = offset.saturating_add(MAX_APPLICATION_FILE_READ).min(length);
            if let Err(error) = file.read_at(offset as u64, &mut output[offset..end]) {
                output.fill(0);
                return Err(ApplicationImageLoanError::File(error));
            }
            offset = end;
        }
        if Sha3_512::digest(&output[..length]) != member.image.artifact_digest() {
            output.fill(0);
            return Err(ApplicationImageLoanError::WrongContent);
        }
        Ok(PreparedApplicationImageLoan {
            member,
            file,
            version,
            bytes: ScrubbedBuffer(Some(output)),
            length,
        })
    }
}

impl<
        'a,
        B: FileReadBackend,
        const OPENS: usize,
        const AUTHORITIES: usize,
        const EXTENTS: usize,
    > PreparedApplicationImageLoan<'a, B, OPENS, AUTHORITIES, EXTENTS>
{
    pub fn seal<const CANDIDATES: usize, const CAPS: usize>(
        mut self,
        service: &'a DeploymentService<CANDIDATES>,
        capabilities: &'a CapabilitySpace<CAPS>,
    ) -> Result<
        ApplicationImageLoan<'a, B, CANDIDATES, CAPS, OPENS, AUTHORITIES, EXTENTS>,
        ApplicationImageLoanError<B::Error>,
    > {
        let current = match self.file.version() {
            Ok(version) => version,
            Err(error) => return Err(ApplicationImageLoanError::File(error)),
        };
        if current != self.version {
            return Err(ApplicationImageLoanError::ChangedVersion);
        }
        let inspect = self.member.inspect;
        let selected = match self.member.seal(service, capabilities) {
            Ok(selected) => selected,
            Err(error) => return Err(ApplicationImageLoanError::Member(error)),
        };
        Ok(ApplicationImageLoan {
            service,
            capabilities,
            inspect,
            selected,
            file: self.file,
            version: self.version,
            bytes: self.bytes.0.take().expect("prepared buffer remains owned"),
            length: self.length,
        })
    }
}

impl<
        B: FileReadBackend,
        const CANDIDATES: usize,
        const CAPS: usize,
        const OPENS: usize,
        const AUTHORITIES: usize,
        const EXTENTS: usize,
    > ApplicationImageLoan<'_, B, CANDIDATES, CAPS, OPENS, AUTHORITIES, EXTENTS>
{
    pub const fn member(&self) -> &SelectedApplicationMember<'_> {
        &self.selected
    }

    pub const fn version(&self) -> RetainedFileVersion {
        self.version
    }

    /// Checks the owners before one scoped observation. A copied byte buffer
    /// cannot be revoked retroactively; an installed consumer must keep its
    /// use inside this call and recheck before every later use.
    pub fn with_bytes<R>(
        &self,
        visitor: impl for<'view> FnOnce(&'view [u8]) -> R,
    ) -> Result<R, ApplicationImageLoanError<B::Error>> {
        self.service
            .authorize(self.capabilities, self.inspect, Rights::READ)
            .map_err(ApplicationImageLoanError::Member)?;
        if self.service.active_release != Some(self.selected.active_release()) {
            return Err(ApplicationImageLoanError::Member(
                DeploymentError::StaleActiveGeneration,
            ));
        }
        if self
            .file
            .version()
            .map_err(ApplicationImageLoanError::File)?
            != self.version
        {
            return Err(ApplicationImageLoanError::ChangedVersion);
        }
        Ok(visitor(&self.bytes[..self.length]))
    }
}

impl<
        B,
        const CANDIDATES: usize,
        const CAPS: usize,
        const OPENS: usize,
        const AUTHORITIES: usize,
        const EXTENTS: usize,
    > Drop for ApplicationImageLoan<'_, B, CANDIDATES, CAPS, OPENS, AUTHORITIES, EXTENTS>
{
    fn drop(&mut self) {
        self.bytes.fill(0);
    }
}
