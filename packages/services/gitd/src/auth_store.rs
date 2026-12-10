use std::path::Path;

use mrml_crypto::erase_secret_bytes;
use mrml_gitd_edge::{
    AccessScopes, GitdAuthentication, OneTimeAccessToken, RepositoryAccessPolicy,
    RepositoryIdentity, RepositoryProfile, TokenAuthority, TokenRecord, MAX_TOKEN_STORE_BYTES,
};
use mrml_runtime::{DirectoryCapability, Text, Vector};

use crate::{DeploymentCatalog, DeploymentRepositoryProfile, GitdConfig};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthenticationStoreError {
    Open,
    Metadata,
    Permissions,
    Size,
    Read,
    Decode,
    Catalog,
    Lock,
    Rollback,
}

/// A production token snapshot source retained before listeners are created.
/// The mutable token filename is resolved beneath this descriptor on every
/// reload, so replacing an ambient parent path cannot redirect authentication.
pub struct RetainedAuthenticationStore {
    directory: DirectoryCapability,
    token_name: Text,
    pepper: [u8; 32],
    gitd_uid: u32,
}

impl RetainedAuthenticationStore {
    pub fn open(config: &GitdConfig) -> Result<Self, AuthenticationStoreError> {
        Self::open_paths(
            &config.token_records,
            &config.token_pepper,
            config.gitd_uid,
            config.gitd_gid,
        )
    }

    fn open_paths(
        token_records: &Path,
        token_pepper: &Path,
        gitd_uid: u32,
        gitd_gid: u32,
    ) -> Result<Self, AuthenticationStoreError> {
        let parent = token_records
            .parent()
            .ok_or(AuthenticationStoreError::Open)?;
        let token_name = token_records
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(AuthenticationStoreError::Open)?;
        if !token_records.is_absolute()
            || token_name.is_empty()
            || token_name.contains('/')
            || token_name == "."
            || token_name == ".."
        {
            return Err(AuthenticationStoreError::Open);
        }
        let directory =
            DirectoryCapability::open_root(parent.to_str().ok_or(AuthenticationStoreError::Open)?)
                .map_err(|_| AuthenticationStoreError::Open)?;
        let metadata = directory
            .metadata()
            .map_err(|_| AuthenticationStoreError::Metadata)?;
        if metadata.uid != gitd_uid
            || metadata.gid != gitd_gid
            || metadata.mode & 0o777 != 0o700
        {
            return Err(AuthenticationStoreError::Permissions);
        }
        Ok(Self {
            directory,
            token_name: token_name.into(),
            pepper: read_pepper(token_pepper, gitd_uid)?,
            gitd_uid,
        })
    }

    pub fn load(
        &self,
        catalog: &DeploymentCatalog,
    ) -> Result<GitdAuthentication, AuthenticationStoreError> {
        let (generation, authority, policies, records) = self.material(catalog)?;
        GitdAuthentication::new_with_generation(generation, authority, policies, records)
            .map_err(|_| AuthenticationStoreError::Catalog)
    }

    pub fn reload(
        &self,
        current: &GitdAuthentication,
        catalog: &DeploymentCatalog,
    ) -> Result<bool, AuthenticationStoreError> {
        let (generation, authority, policies, records) = self.material(catalog)?;
        current
            .replace_authenticated_snapshot(generation, authority, policies, records)
            .map_err(|error| match error {
                mrml_gitd_edge::AuthenticationError::StaleGeneration => {
                    AuthenticationStoreError::Rollback
                }
                _ => AuthenticationStoreError::Catalog,
            })
    }

    fn material(
        &self,
        catalog: &DeploymentCatalog,
    ) -> Result<
        (
            u64,
            TokenAuthority,
            Vector<RepositoryAccessPolicy>,
            Vector<TokenRecord>,
        ),
        AuthenticationStoreError,
    > {
        let authority =
            TokenAuthority::new(self.pepper).map_err(|_| AuthenticationStoreError::Decode)?;
        let bytes = self.read_snapshot()?;
        authentication_material(authority, &bytes, catalog)
    }

    /// Serialize ref publication against durable token administration. The
    /// marker only confirms the generation of the already-authenticated grant.
    pub fn with_current_generation(
        &self,
        generation: u64,
        publish: &mut dyn FnMut(),
    ) -> Result<(), AuthenticationStoreError> {
        let _lock = lock_token_administration(&self.directory, self.gitd_uid)?;
        let (mut file, _) = self.open_snapshot()?;
        let mut marker = [0; 16];
        file.read_exact(&mut marker)
            .map_err(|_| AuthenticationStoreError::Read)?;
        if TokenAuthority::snapshot_generation_marker(&marker) != Ok(generation) {
            return Err(AuthenticationStoreError::Rollback);
        }
        publish();
        Ok(())
    }

    fn open_snapshot(&self) -> Result<(mrml_runtime::File, usize), AuthenticationStoreError> {
        let file = self
            .directory
            .open_regular(self.token_name.as_str())
            .map_err(|_| AuthenticationStoreError::Open)?;
        let metadata = file
            .metadata()
            .map_err(|_| AuthenticationStoreError::Metadata)?;
        let file_length = file.len().map_err(|_| AuthenticationStoreError::Metadata)?;
        if metadata.links != 1
            || (metadata.uid != 0 && metadata.uid != self.gitd_uid)
            || metadata.mode & 0o077 != 0
            || metadata.mode & 0o400 == 0
            || !(52..=MAX_TOKEN_STORE_BYTES as u64).contains(&file_length)
        {
            return Err(AuthenticationStoreError::Permissions);
        }
        let length = usize::try_from(file_length).map_err(|_| AuthenticationStoreError::Size)?;
        Ok((file, length))
    }

    fn read_snapshot(&self) -> Result<Vec<u8>, AuthenticationStoreError> {
        let (mut file, length) = self.open_snapshot()?;
        let mut bytes = vec![0u8; length];
        file.read_exact(&mut bytes)
            .map_err(|_| AuthenticationStoreError::Read)?;
        Ok(bytes)
    }
}

impl Drop for RetainedAuthenticationStore {
    fn drop(&mut self) {
        erase_secret_bytes(&mut self.pepper);
    }
}

struct TokenStoreLocation {
    directory: DirectoryCapability,
    name: String,
}

impl TokenStoreLocation {
    fn open(path: &Path, gitd_uid: u32) -> Result<Self, AuthenticationStoreError> {
        if !path.is_absolute() {
            return Err(AuthenticationStoreError::Open);
        }
        let parent = path.parent().ok_or(AuthenticationStoreError::Open)?;
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty() && !name.contains('/'))
            .ok_or(AuthenticationStoreError::Open)?;
        let directory =
            DirectoryCapability::open_root(parent.to_str().ok_or(AuthenticationStoreError::Open)?)
                .map_err(|_| AuthenticationStoreError::Open)?;
        let metadata = directory
            .metadata()
            .map_err(|_| AuthenticationStoreError::Metadata)?;
        if metadata.uid != gitd_uid || metadata.mode & 0o777 != 0o700 {
            return Err(AuthenticationStoreError::Permissions);
        }
        Ok(Self {
            directory,
            name: name.into(),
        })
    }

    fn entry_exists(&self, name: &str) -> Result<bool, AuthenticationStoreError> {
        Ok(self
            .directory
            .read_directory()
            .map_err(|_| AuthenticationStoreError::Read)?
            .iter()
            .any(|entry| entry.name.as_str() == name))
    }

    fn open_secure(
        &self,
        name: &str,
        gitd_uid: u32,
        minimum: u64,
        maximum: u64,
    ) -> Result<mrml_runtime::File, AuthenticationStoreError> {
        let file = self
            .directory
            .open_regular(name)
            .map_err(|_| AuthenticationStoreError::Open)?;
        let metadata = file
            .metadata()
            .map_err(|_| AuthenticationStoreError::Metadata)?;
        let length = file.len().map_err(|_| AuthenticationStoreError::Metadata)?;
        if metadata.links != 1
            || (metadata.uid != 0 && metadata.uid != gitd_uid)
            || metadata.mode & 0o077 != 0
            || metadata.mode & 0o400 == 0
            || !(minimum..=maximum).contains(&length)
        {
            return Err(AuthenticationStoreError::Permissions);
        }
        Ok(file)
    }
}

pub fn initialize_empty_token_store(
    path: &Path,
    pepper_path: &Path,
    gitd_uid: u32,
) -> Result<(), AuthenticationStoreError> {
    let location = TokenStoreLocation::open(path, gitd_uid)?;
    if location.entry_exists(&location.name)? {
        return Err(AuthenticationStoreError::Open);
    }
    let mut pepper = read_pepper(pepper_path, gitd_uid)?;
    let authority = TokenAuthority::new(pepper).map_err(|_| AuthenticationStoreError::Decode);
    erase_secret_bytes(&mut pepper);
    let bytes = authority?
        .encode_record_snapshot(1, &[])
        .map_err(|_| AuthenticationStoreError::Decode)?;
    let temporary = format!(".tokens.v2.initialize.{}", std::process::id());
    let result = (|| {
        let mut file = location
            .directory
            .create_new_file(&temporary, 0o600)
            .map_err(|_| AuthenticationStoreError::Open)?;
        file.write_all(&bytes)
            .and_then(|()| file.sync())
            .map_err(|_| AuthenticationStoreError::Read)?;
        location
            .directory
            .hard_link_child(&temporary, &location.name)
            .map_err(|_| AuthenticationStoreError::Open)?;
        location
            .directory
            .remove_file(&temporary)
            .map_err(|_| AuthenticationStoreError::Open)?;
        location
            .directory
            .sync()
            .map_err(|_| AuthenticationStoreError::Read)
    })();
    if result.is_err() {
        let _ = location.directory.remove_file(&temporary);
    }
    result
}

pub fn issue_access_token(
    path: &Path,
    pepper_path: &Path,
    gitd_uid: u32,
    repository: RepositoryIdentity,
    scopes: AccessScopes,
    valid_from: u64,
    expires_at: u64,
    revocation_generation: u64,
    label: &str,
) -> Result<OneTimeAccessToken, AuthenticationStoreError> {
    let location = TokenStoreLocation::open(path, gitd_uid)?;
    let _lock = lock_token_administration(&location.directory, gitd_uid)?;
    let (authority, generation, mut records) =
        load_token_authority(&location, pepper_path, gitd_uid)?;
    let (token, record) = authority
        .issue(
            repository,
            scopes,
            valid_from,
            expires_at,
            revocation_generation,
            label,
        )
        .map_err(|_| AuthenticationStoreError::Decode)?;
    records.push(record);
    replace_token_store(
        &location,
        gitd_uid,
        &authority,
        generation
            .checked_add(1)
            .ok_or(AuthenticationStoreError::Decode)?,
        &records,
    )?;
    Ok(token)
}

pub fn revoke_access_token(
    path: &Path,
    pepper_path: &Path,
    gitd_uid: u32,
    encoded_token: &str,
) -> Result<bool, AuthenticationStoreError> {
    let location = TokenStoreLocation::open(path, gitd_uid)?;
    let _lock = lock_token_administration(&location.directory, gitd_uid)?;
    let (authority, generation, mut records) =
        load_token_authority(&location, pepper_path, gitd_uid)?;
    let removed = authority
        .revoke_encoded_token(&mut records, encoded_token)
        .map_err(|_| AuthenticationStoreError::Decode)?;
    if removed {
        replace_token_store(
            &location,
            gitd_uid,
            &authority,
            generation
                .checked_add(1)
                .ok_or(AuthenticationStoreError::Decode)?,
            &records,
        )?;
    }
    Ok(removed)
}

fn load_token_authority(
    location: &TokenStoreLocation,
    pepper_path: &Path,
    gitd_uid: u32,
) -> Result<(TokenAuthority, u64, Vector<TokenRecord>), AuthenticationStoreError> {
    let mut pepper = read_pepper(pepper_path, gitd_uid)?;
    let authority = TokenAuthority::new(pepper).map_err(|_| AuthenticationStoreError::Decode);
    erase_secret_bytes(&mut pepper);
    let authority = authority?;
    let mut file =
        location.open_secure(&location.name, gitd_uid, 52, MAX_TOKEN_STORE_BYTES as u64)?;
    let length = usize::try_from(file.len().map_err(|_| AuthenticationStoreError::Metadata)?)
        .map_err(|_| AuthenticationStoreError::Size)?;
    let mut bytes = vec![0; length];
    file.read_exact(&mut bytes)
        .map_err(|_| AuthenticationStoreError::Read)?;
    let (generation, records) = authority
        .decode_record_snapshot(&bytes)
        .map_err(|_| AuthenticationStoreError::Decode)?;
    Ok((authority, generation, records))
}

fn replace_token_store(
    location: &TokenStoreLocation,
    gitd_uid: u32,
    authority: &TokenAuthority,
    generation: u64,
    records: &[TokenRecord],
) -> Result<(), AuthenticationStoreError> {
    let _existing =
        location.open_secure(&location.name, gitd_uid, 52, MAX_TOKEN_STORE_BYTES as u64)?;
    let bytes = authority
        .encode_record_snapshot(generation, records)
        .map_err(|_| AuthenticationStoreError::Decode)?;
    let temporary = format!(".tokens.v2.replace.{}", std::process::id());
    let result = (|| {
        let mut file = location
            .directory
            .create_new_file(&temporary, 0o600)
            .map_err(|_| AuthenticationStoreError::Open)?;
        test_process_exit_at_boundary(1);
        file.write_all(&bytes)
            .map_err(|_| AuthenticationStoreError::Read)?;
        test_process_exit_at_boundary(2);
        file.sync().map_err(|_| AuthenticationStoreError::Read)?;
        test_process_exit_at_boundary(3);
        location
            .directory
            .rename_child(&temporary, &location.name)
            .map_err(|_| AuthenticationStoreError::Open)?;
        test_process_exit_at_boundary(4);
        location
            .directory
            .sync()
            .map_err(|_| AuthenticationStoreError::Read)?;
        test_process_exit_at_boundary(5);
        Ok(())
    })();
    if result.is_err() {
        let _ = location.directory.remove_file(&temporary);
    }
    result
}

#[cfg(not(test))]
fn test_process_exit_at_boundary(_: u8) {}

#[cfg(test)]
fn test_process_exit_at_boundary(boundary: u8) {
    if std::env::var("MRML_TEST_TOKEN_STORE_EXIT_BOUNDARY")
        .ok()
        .and_then(|value| value.parse::<u8>().ok())
        == Some(boundary)
    {
        std::process::exit(91);
    }
}

fn lock_token_administration(
    directory: &DirectoryCapability,
    gitd_uid: u32,
) -> Result<mrml_runtime::File, AuthenticationStoreError> {
    let name = ".tokens.v2.admin.lock";
    let lock = match directory.open_regular(name) {
        Ok(lock) => lock,
        Err(_) => match directory.create_new_file(name, 0o600) {
            Ok(lock) => lock,
            Err(_) => directory
                .open_regular(name)
                .map_err(|_| AuthenticationStoreError::Lock)?,
        },
    };
    let metadata = lock
        .metadata()
        .map_err(|_| AuthenticationStoreError::Lock)?;
    if metadata.links != 1
        || (metadata.uid != 0 && metadata.uid != gitd_uid)
        || metadata.mode & 0o777 != 0o600
    {
        return Err(AuthenticationStoreError::Lock);
    }
    lock.lock_exclusive()
        .map_err(|_| AuthenticationStoreError::Lock)?;
    Ok(lock)
}

pub fn load_gitd_authentication(
    config: &GitdConfig,
    catalog: &DeploymentCatalog,
) -> Result<GitdAuthentication, AuthenticationStoreError> {
    let (generation, authority, policies, records) = load_gitd_authentication_material(
        &config.token_records,
        &config.token_pepper,
        config.gitd_uid,
        catalog,
    )?;
    GitdAuthentication::new_with_generation(generation, authority, policies, records)
        .map_err(|_| AuthenticationStoreError::Catalog)
}

pub fn reload_gitd_authentication(
    current: &GitdAuthentication,
    config: &GitdConfig,
    catalog: &DeploymentCatalog,
) -> Result<bool, AuthenticationStoreError> {
    reload_gitd_authentication_from_store(
        current,
        &config.token_records,
        &config.token_pepper,
        config.gitd_uid,
        catalog,
    )
}

fn reload_gitd_authentication_from_store(
    current: &GitdAuthentication,
    token_records: &Path,
    token_pepper: &Path,
    gitd_uid: u32,
    catalog: &DeploymentCatalog,
) -> Result<bool, AuthenticationStoreError> {
    let (generation, authority, policies, records) =
        load_gitd_authentication_material(token_records, token_pepper, gitd_uid, catalog)?;
    current
        .replace_authenticated_snapshot(generation, authority, policies, records)
        .map_err(|error| match error {
            mrml_gitd_edge::AuthenticationError::StaleGeneration => AuthenticationStoreError::Rollback,
            _ => AuthenticationStoreError::Catalog,
        })
}

fn load_gitd_authentication_material(
    token_records: &Path,
    token_pepper: &Path,
    gitd_uid: u32,
    catalog: &DeploymentCatalog,
) -> Result<
    (
        u64,
        TokenAuthority,
        Vector<RepositoryAccessPolicy>,
        Vector<TokenRecord>,
    ),
    AuthenticationStoreError,
> {
    let mut pepper = read_pepper(token_pepper, gitd_uid)?;
    let authority = TokenAuthority::new(pepper).map_err(|_| AuthenticationStoreError::Decode);
    erase_secret_bytes(&mut pepper);
    let authority = authority?;
    let bytes = read_token_store(token_records, gitd_uid)?;
    authentication_material(authority, &bytes, catalog)
}

fn authentication_material(
    authority: TokenAuthority,
    bytes: &[u8],
    catalog: &DeploymentCatalog,
) -> Result<
    (
        u64,
        TokenAuthority,
        Vector<RepositoryAccessPolicy>,
        Vector<TokenRecord>,
    ),
    AuthenticationStoreError,
> {
    let (generation, records) = authority
        .decode_record_snapshot(bytes)
        .map_err(|_| AuthenticationStoreError::Decode)?;
    let mut policies = Vector::new();
    policies
        .try_reserve_exact(catalog.repositories.len())
        .map_err(|_| AuthenticationStoreError::Size)?;
    for entry in &catalog.repositories {
        let repository = RepositoryIdentity::parse(entry.repository.as_str())
            .map_err(|_| AuthenticationStoreError::Catalog)?;
        let profile = match entry.profile.class {
            DeploymentRepositoryProfile::PublicRead => RepositoryProfile::PublicRead,
            DeploymentRepositoryProfile::Private => RepositoryProfile::Private,
            DeploymentRepositoryProfile::Protected => RepositoryProfile::Protected,
        };
        policies.push(RepositoryAccessPolicy {
            repository,
            profile,
            revocation_generation: entry.revocation_generation.0,
        });
    }
    Ok((generation, authority, policies, records))
}

fn read_pepper(path: &Path, gitd_uid: u32) -> Result<[u8; 32], AuthenticationStoreError> {
    let mut file = secure_file(path, gitd_uid, 32, 32)?;
    let mut pepper = [0u8; 32];
    file.read_exact(&mut pepper)
        .map_err(|_| AuthenticationStoreError::Read)?;
    if pepper == [0; 32] {
        erase_secret_bytes(&mut pepper);
        return Err(AuthenticationStoreError::Decode);
    }
    Ok(pepper)
}

fn read_token_store(path: &Path, gitd_uid: u32) -> Result<Vec<u8>, AuthenticationStoreError> {
    let mut file = secure_file(path, gitd_uid, 52, MAX_TOKEN_STORE_BYTES as u64)?;
    let length = usize::try_from(file.len().map_err(|_| AuthenticationStoreError::Metadata)?)
        .map_err(|_| AuthenticationStoreError::Size)?;
    let mut bytes = vec![0u8; length];
    file.read_exact(&mut bytes)
        .map_err(|_| AuthenticationStoreError::Read)?;
    Ok(bytes)
}

fn secure_file(
    path: &Path,
    gitd_uid: u32,
    minimum: u64,
    maximum: u64,
) -> Result<mrml_runtime::File, AuthenticationStoreError> {
    if !path.is_absolute() {
        return Err(AuthenticationStoreError::Open);
    }
    let parent = path.parent().ok_or(AuthenticationStoreError::Open)?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(AuthenticationStoreError::Open)?;
    let directory = DirectoryCapability::open_root(
        parent.to_str().ok_or(AuthenticationStoreError::Open)?,
    )
    .map_err(|_| AuthenticationStoreError::Open)?;
    let file = directory
        .open_regular(name)
        .map_err(|_| AuthenticationStoreError::Open)?;
    let metadata = file
        .metadata()
        .map_err(|_| AuthenticationStoreError::Metadata)?;
    let length = file
        .len()
        .map_err(|_| AuthenticationStoreError::Metadata)?;
    let mode = metadata.mode & 0o777;
    if metadata.links != 1
        || (metadata.uid != 0 && metadata.uid != gitd_uid)
        || mode & 0o077 != 0
        || mode & 0o400 == 0
        || !(minimum..=maximum).contains(&length)
    {
        return Err(AuthenticationStoreError::Permissions);
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

    #[test]
    fn hosted_store_requires_exact_private_files_and_authenticated_bytes() {
        let root =
            std::env::temp_dir().join(format!("mrml-gitd-auth-store-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        let pepper_path = root.join("pepper");
        fs::write(&pepper_path, [0x41; 32]).unwrap();
        fs::set_permissions(&pepper_path, fs::Permissions::from_mode(0o400)).unwrap();
        let uid = fs::metadata(&pepper_path).unwrap().uid();
        let mut pepper = read_pepper(&pepper_path, uid).unwrap();
        let authority = TokenAuthority::new(pepper).unwrap();
        erase_secret_bytes(&mut pepper);
        let store_path = root.join("tokens.v1");
        let encoded = authority.encode_records(&[]).unwrap();
        fs::write(&store_path, &encoded).unwrap();
        fs::set_permissions(&store_path, fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(
            &read_token_store(&store_path, uid).unwrap()[..],
            &encoded[..]
        );

        fs::set_permissions(&store_path, fs::Permissions::from_mode(0o440)).unwrap();
        assert_eq!(
            read_token_store(&store_path, uid),
            Err(AuthenticationStoreError::Permissions)
        );
        fs::set_permissions(&store_path, fs::Permissions::from_mode(0o400)).unwrap();
        let link = root.join("tokens-link");
        symlink(&store_path, &link).unwrap();
        assert_eq!(
            read_token_store(&link, uid),
            Err(AuthenticationStoreError::Open)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn empty_store_initialization_is_authenticated_and_never_overwrites() {
        let root =
            std::env::temp_dir().join(format!("mrml-gitd-auth-initialize-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let uid = fs::metadata(&root).unwrap().uid();
        let pepper_path = root.join("pepper");
        fs::write(&pepper_path, [0x52; 32]).unwrap();
        fs::set_permissions(&pepper_path, fs::Permissions::from_mode(0o400)).unwrap();
        let store_path = root.join("tokens.v1");
        assert_eq!(
            initialize_empty_token_store(&store_path, &pepper_path, uid),
            Ok(())
        );
        let mut pepper = read_pepper(&pepper_path, uid).unwrap();
        let authority = TokenAuthority::new(pepper).unwrap();
        erase_secret_bytes(&mut pepper);
        let (generation, records) = authority
            .decode_record_snapshot(&fs::read(&store_path).unwrap())
            .unwrap();
        assert_eq!(generation, 1);
        assert!(records.is_empty());
        let gid = fs::metadata(&root).unwrap().gid();
        let retained =
            RetainedAuthenticationStore::open_paths(&store_path, &pepper_path, uid, gid).unwrap();
        let mut token = issue_access_token(
            &store_path,
            &pepper_path,
            uid,
            RepositoryIdentity::parse("owner/repository").unwrap(),
            AccessScopes::READ.union(AccessScopes::WRITE),
            10,
            20,
            3,
            "operator-issued",
        )
        .unwrap();
        let encoded = token
            .expose_once(|value| mrml_runtime::Text::from(value))
            .unwrap();
        let published = core::cell::Cell::new(0);
        retained
            .with_current_generation(2, &mut || published.set(published.get() + 1))
            .unwrap();
        assert_eq!(
            revoke_access_token(&store_path, &pepper_path, uid, &encoded),
            Ok(true)
        );
        assert_eq!(
            retained.with_current_generation(2, &mut || published.set(published.get() + 1)),
            Err(AuthenticationStoreError::Rollback)
        );
        assert_eq!(published.get(), 1);
        assert_eq!(
            revoke_access_token(&store_path, &pepper_path, uid, &encoded),
            Ok(false)
        );
        let (generation, records) = authority
            .decode_record_snapshot(&fs::read(&store_path).unwrap())
            .unwrap();
        assert_eq!(generation, 3);
        assert!(records.is_empty());
        assert_eq!(
            initialize_empty_token_store(&store_path, &pepper_path, uid),
            Err(AuthenticationStoreError::Open)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn token_update_remains_bound_to_retained_parent_directory() {
        let root = std::env::temp_dir().join(format!(
            "mrml-gitd-auth-retained-update-{}",
            std::process::id()
        ));
        let displaced = root.with_extension("displaced");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&displaced);
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let uid = fs::metadata(&root).unwrap().uid();
        let pepper_path = root.join("pepper");
        let store_path = root.join("tokens.v1");
        fs::write(&pepper_path, [0x62; 32]).unwrap();
        fs::set_permissions(&pepper_path, fs::Permissions::from_mode(0o400)).unwrap();
        initialize_empty_token_store(&store_path, &pepper_path, uid).unwrap();

        let location = TokenStoreLocation::open(&store_path, uid).unwrap();
        let _lock = lock_token_administration(&location.directory, uid).unwrap();
        let (authority, generation, mut records) =
            load_token_authority(&location, &pepper_path, uid).unwrap();
        let (_token, record) = authority
            .issue(
                RepositoryIdentity::parse("owner/retained").unwrap(),
                AccessScopes::READ,
                10,
                20,
                1,
                "retained-update",
            )
            .unwrap();
        records.push(record);
        fs::rename(&root, &displaced).unwrap();
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

        replace_token_store(&location, uid, &authority, generation + 1, &records).unwrap();
        let (persisted_generation, persisted_records) = authority
            .decode_record_snapshot(&fs::read(displaced.join("tokens.v1")).unwrap())
            .unwrap();
        assert_eq!(persisted_generation, 2);
        assert_eq!(persisted_records.len(), 1);
        assert!(!root.join("tokens.v1").exists());

        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(displaced).unwrap();
    }

    #[test]
    fn concurrent_issuers_serialize_without_lost_updates() {
        let root =
            std::env::temp_dir().join(format!("mrml-gitd-auth-concurrent-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let uid = fs::metadata(&root).unwrap().uid();
        let pepper_path = root.join("pepper");
        fs::write(&pepper_path, [0x63; 32]).unwrap();
        fs::set_permissions(&pepper_path, fs::Permissions::from_mode(0o400)).unwrap();
        let store_path = root.join("tokens.v2");
        initialize_empty_token_store(&store_path, &pepper_path, uid).unwrap();
        let mut workers = Vec::new();
        for label in ["first", "second"] {
            let store_path = store_path.clone();
            let pepper_path = pepper_path.clone();
            workers.push(std::thread::spawn(move || {
                issue_access_token(
                    &store_path,
                    &pepper_path,
                    uid,
                    RepositoryIdentity::parse("owner/repository").unwrap(),
                    AccessScopes::READ,
                    10,
                    20,
                    3,
                    label,
                )
                .map(|_| ())
            }));
        }
        for worker in workers {
            assert_eq!(worker.join().unwrap(), Ok(()));
        }
        let mut pepper = read_pepper(&pepper_path, uid).unwrap();
        let authority = TokenAuthority::new(pepper).unwrap();
        erase_secret_bytes(&mut pepper);
        let (generation, records) = authority
            .decode_record_snapshot(&fs::read(&store_path).unwrap())
            .unwrap();
        assert_eq!(generation, 3);
        assert_eq!(records.len(), 2);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn live_reload_revokes_without_restart_and_rejects_store_rollback() {
        let root =
            std::env::temp_dir().join(format!("mrml-gitd-auth-live-reload-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let uid = fs::metadata(&root).unwrap().uid();
        let pepper_path = root.join("pepper");
        fs::write(&pepper_path, [0x74; 32]).unwrap();
        fs::set_permissions(&pepper_path, fs::Permissions::from_mode(0o400)).unwrap();
        let store_path = root.join("tokens.v2");
        initialize_empty_token_store(&store_path, &pepper_path, uid).unwrap();
        let repository = RepositoryIdentity::parse("owner/live").unwrap();
        let mut token = issue_access_token(
            &store_path,
            &pepper_path,
            uid,
            repository.clone(),
            AccessScopes::READ,
            10,
            30,
            4,
            "emergency-revocation",
        )
        .unwrap();
        let encoded = token.reveal_once().unwrap();
        let headers: mrml_runtime::Vector<mrml_http::Header> = [mrml_http::Header {
            name: "authorization".into(),
            value: mrml_runtime::mrml_format!("Bearer {encoded}"),
        }]
        .into();
        let catalog = DeploymentCatalog {
            repositories: vec![crate::DeploymentRepository {
                repository: mrml_git::RepositoryIdentity::parse("owner/live").unwrap(),
                profile: crate::DeploymentProfile {
                    name: "private".into(),
                    class: DeploymentRepositoryProfile::Private,
                    max_object_bytes: 1024,
                },
                repository_generation: mrml_git::RepositoryGeneration(1),
                trust_generation: mrml_git::TrustGeneration(1),
                revocation_generation: mrml_git::RevocationGeneration(4),
            }],
        };
        let (generation, authority, policies, records) =
            load_gitd_authentication_material(&store_path, &pepper_path, uid, &catalog).unwrap();
        let current =
            GitdAuthentication::new_with_generation(generation, authority, policies, records)
                .unwrap();
        assert_eq!(
            current.authorize(&headers, &repository, mrml_gitd_edge::RepositoryAction::Read, 20),
            Ok(mrml_gitd_edge::AuthenticatedAccess::Token)
        );
        let previous = fs::read(&store_path).unwrap();
        assert_eq!(
            revoke_access_token(&store_path, &pepper_path, uid, &encoded),
            Ok(true)
        );
        assert_eq!(
            reload_gitd_authentication_from_store(
                &current,
                &store_path,
                &pepper_path,
                uid,
                &catalog,
            ),
            Ok(true)
        );
        assert_eq!(current.generation(), 3);
        assert_eq!(
            current.authorize(&headers, &repository, mrml_gitd_edge::RepositoryAction::Read, 20),
            Err(mrml_gitd_edge::AuthenticationError::Denied)
        );
        fs::write(&store_path, previous).unwrap();
        assert_eq!(
            reload_gitd_authentication_from_store(
                &current,
                &store_path,
                &pepper_path,
                uid,
                &catalog,
            ),
            Err(AuthenticationStoreError::Rollback)
        );
        assert_eq!(current.generation(), 3);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn retained_reload_survives_ambient_token_directory_replacement() {
        let root = std::env::temp_dir().join(format!(
            "mrml-gitd-auth-retained-reload-{}",
            std::process::id()
        ));
        let displaced = root.with_extension("displaced");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&displaced);
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let metadata = fs::metadata(&root).unwrap();
        let uid = metadata.uid();
        let gid = metadata.gid();
        let pepper_path = root.join("pepper");
        fs::write(&pepper_path, [0x76; 32]).unwrap();
        fs::set_permissions(&pepper_path, fs::Permissions::from_mode(0o400)).unwrap();
        let store_path = root.join("tokens.v2");
        initialize_empty_token_store(&store_path, &pepper_path, uid).unwrap();
        let repository = RepositoryIdentity::parse("owner/retained").unwrap();
        let mut token = issue_access_token(
            &store_path,
            &pepper_path,
            uid,
            repository.clone(),
            AccessScopes::READ,
            10,
            30,
            4,
            "retained-revocation",
        )
        .unwrap();
        let encoded = token.reveal_once().unwrap();
        let catalog = DeploymentCatalog {
            repositories: vec![crate::DeploymentRepository {
                repository: mrml_git::RepositoryIdentity::parse("owner/retained").unwrap(),
                profile: crate::DeploymentProfile {
                    name: "private".into(),
                    class: DeploymentRepositoryProfile::Private,
                    max_object_bytes: 1024,
                },
                repository_generation: mrml_git::RepositoryGeneration(1),
                trust_generation: mrml_git::TrustGeneration(1),
                revocation_generation: mrml_git::RevocationGeneration(4),
            }],
        };
        let retained =
            RetainedAuthenticationStore::open_paths(&store_path, &pepper_path, uid, gid).unwrap();
        let current = retained.load(&catalog).unwrap();

        fs::rename(&root, &displaced).unwrap();
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(retained.reload(&current, &catalog), Ok(false));

        assert_eq!(
            revoke_access_token(
                &displaced.join("tokens.v2"),
                &displaced.join("pepper"),
                uid,
                &encoded,
            ),
            Ok(true)
        );
        assert_eq!(retained.reload(&current, &catalog), Ok(true));
        assert_eq!(current.generation(), 3);
        fs::remove_dir_all(root).unwrap();
        fs::remove_dir_all(displaced).unwrap();
    }

    #[test]
    fn concurrent_issue_and_revoke_serialize_without_lost_updates() {
        let root = std::env::temp_dir().join(format!(
            "mrml-gitd-auth-issue-revoke-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let uid = fs::metadata(&root).unwrap().uid();
        let pepper_path = root.join("pepper");
        fs::write(&pepper_path, [0x75; 32]).unwrap();
        fs::set_permissions(&pepper_path, fs::Permissions::from_mode(0o400)).unwrap();
        let store_path = root.join("tokens.v2");
        initialize_empty_token_store(&store_path, &pepper_path, uid).unwrap();
        let mut existing = issue_access_token(
            &store_path,
            &pepper_path,
            uid,
            RepositoryIdentity::parse("owner/repository").unwrap(),
            AccessScopes::READ,
            10,
            20,
            3,
            "existing",
        )
        .unwrap();
        let existing = existing.reveal_once().unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
        let issue_store = store_path.clone();
        let issue_pepper = pepper_path.clone();
        let issue_barrier = barrier.clone();
        let issue = std::thread::spawn(move || {
            issue_barrier.wait();
            issue_access_token(
                &issue_store,
                &issue_pepper,
                uid,
                RepositoryIdentity::parse("owner/repository").unwrap(),
                AccessScopes::WRITE,
                10,
                20,
                3,
                "concurrent-issue",
            )
            .map(|_| ())
        });
        let revoke_store = store_path.clone();
        let revoke_pepper = pepper_path.clone();
        let revoke_barrier = barrier.clone();
        let revoke = std::thread::spawn(move || {
            revoke_barrier.wait();
            revoke_access_token(&revoke_store, &revoke_pepper, uid, &existing)
        });
        barrier.wait();
        assert_eq!(issue.join().unwrap(), Ok(()));
        assert_eq!(revoke.join().unwrap(), Ok(true));
        let mut pepper = read_pepper(&pepper_path, uid).unwrap();
        let authority = TokenAuthority::new(pepper).unwrap();
        erase_secret_bytes(&mut pepper);
        let (generation, records) = authority
            .decode_record_snapshot(&fs::read(&store_path).unwrap())
            .unwrap();
        assert_eq!(generation, 4);
        assert_eq!(records.len(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn concurrent_duplicate_revocations_advance_exactly_once() {
        let root = std::env::temp_dir().join(format!(
            "mrml-gitd-auth-revoke-revoke-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let uid = fs::metadata(&root).unwrap().uid();
        let pepper_path = root.join("pepper");
        fs::write(&pepper_path, [0x76; 32]).unwrap();
        fs::set_permissions(&pepper_path, fs::Permissions::from_mode(0o400)).unwrap();
        let store_path = root.join("tokens.v2");
        initialize_empty_token_store(&store_path, &pepper_path, uid).unwrap();
        let mut token = issue_access_token(
            &store_path,
            &pepper_path,
            uid,
            RepositoryIdentity::parse("owner/repository").unwrap(),
            AccessScopes::READ,
            10,
            20,
            3,
            "duplicate-revoke",
        )
        .unwrap();
        let token = token.reveal_once().unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
        let mut workers = Vec::new();
        for _ in 0..2 {
            let store_path = store_path.clone();
            let pepper_path = pepper_path.clone();
            let barrier = barrier.clone();
            let token = token.clone();
            workers.push(std::thread::spawn(move || {
                barrier.wait();
                revoke_access_token(&store_path, &pepper_path, uid, &token)
            }));
        }
        barrier.wait();
        let mut results = [
            workers.remove(0).join().unwrap(),
            workers.remove(0).join().unwrap(),
        ];
        results.sort_unstable_by_key(|result| match result {
            Ok(value) => *value as u8,
            Err(_) => 2,
        });
        assert_eq!(results, [Ok(false), Ok(true)]);
        let mut pepper = read_pepper(&pepper_path, uid).unwrap();
        let authority = TokenAuthority::new(pepper).unwrap();
        erase_secret_bytes(&mut pepper);
        let (generation, records) = authority
            .decode_record_snapshot(&fs::read(&store_path).unwrap())
            .unwrap();
        assert_eq!(generation, 3);
        assert!(records.is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn token_store_recovers_process_exit_at_every_replace_boundary() {
        const CHILD_ROOT: &str = "MRML_TEST_TOKEN_STORE_EXIT_ROOT";
        if let (Ok(root), Ok(_)) = (
            std::env::var(CHILD_ROOT),
            std::env::var("MRML_TEST_TOKEN_STORE_EXIT_BOUNDARY"),
        ) {
            let root = std::path::PathBuf::from(root);
            let uid = fs::metadata(&root).unwrap().uid();
            let result = issue_access_token(
                &root.join("tokens.v2"),
                &root.join("pepper"),
                uid,
                RepositoryIdentity::parse("owner/repository").unwrap(),
                AccessScopes::READ,
                10,
                20,
                3,
                "fault-injected",
            );
            panic!("fault-injected child reached the end: {result:?}");
        }

        for boundary in 1u8..=5 {
            let root = std::env::temp_dir().join(format!(
                "mrml-gitd-auth-exit-{}-{boundary}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            let uid = fs::metadata(&root).unwrap().uid();
            let pepper_path = root.join("pepper");
            fs::write(&pepper_path, [0x77; 32]).unwrap();
            fs::set_permissions(&pepper_path, fs::Permissions::from_mode(0o400)).unwrap();
            let store_path = root.join("tokens.v2");
            initialize_empty_token_store(&store_path, &pepper_path, uid).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg("auth_store::tests::token_store_recovers_process_exit_at_every_replace_boundary")
                .arg("--nocapture")
                .env(CHILD_ROOT, &root)
                .env("MRML_TEST_TOKEN_STORE_EXIT_BOUNDARY", boundary.to_string())
                .status()
                .unwrap();
            // The MRML test launcher reports an inner test process's deliberate
            // nonzero exit as its own test-failure status.
            assert_eq!(status.code(), Some(101));
            let mut pepper = read_pepper(&pepper_path, uid).unwrap();
            let authority = TokenAuthority::new(pepper).unwrap();
            erase_secret_bytes(&mut pepper);
            let (generation, records) = authority
                .decode_record_snapshot(&fs::read(&store_path).unwrap())
                .unwrap();
            if boundary < 4 {
                assert_eq!((generation, records.len()), (1, 0));
            } else {
                assert_eq!((generation, records.len()), (2, 1));
            }
            fs::remove_dir_all(root).unwrap();
        }
    }
}
