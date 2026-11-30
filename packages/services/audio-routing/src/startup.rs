//! Local startup rehearsal. A reservation is private until the adapter has both
//! authenticated peers. Preflight never publishes handles or moves samples.
use crate::{Endpoint, Grants, Router, release::ReleaseRoles};

/// Supplied by the scoped grant owner. The wire message never selects these.
#[derive(Clone, Copy)]
pub struct StreamGrant {
    pub principal: u64,
    pub grant: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub enum StartupError {
    Direction,
    ClientUnavailable,
    DriverUnavailable,
    GrantWithdrawn,
}

/// Owns exactly the router-side reservations made during this check. Dropping,
/// failing or successfully finishing the check releases both. Other streams
/// in this directory keep their original lifetime.
#[must_use]
pub struct StartupCheck<'a, const P: usize, const S: usize> {
    directory: &'a mut Router<P, S>,
    endpoint: Endpoint,
    client: (StreamGrant, u64),
    driver: Option<(StreamGrant, u64)>,
}

/// Three authenticated, parseable PE images matched against one independently
/// selected system generation. This evidence has no runtime endpoint authority.
pub struct ExecutableRoles(ReleaseRoles);
impl ExecutableRoles {
    pub fn verify(
        generation: mrml_package_format::SystemGenerationView<'_>,
        client_id: &str,
        driver_id: &str,
        direction: crate::Direction,
        client: &mrml_kernel::VerifiedExecutable<'_>,
        router: &mrml_kernel::VerifiedExecutable<'_>,
        driver: &mrml_kernel::VerifiedExecutable<'_>,
    ) -> Option<Self> {
        ReleaseRoles::select(
            generation,
            client_id,
            driver_id,
            direction,
            client.artifact(),
            router.artifact(),
            driver.artifact(),
        )
        .map(Self)
    }
    pub fn preflight<'a, const P: usize, const S: usize>(
        &self,
        directory: &'a mut Router<P, S>,
        endpoint: Endpoint,
        client: StreamGrant,
        auth: &impl Grants,
    ) -> Result<StartupCheck<'a, P, S>, StartupError> {
        if endpoint.direction != self.0.direction() {
            return Err(StartupError::Direction);
        }
        let stream = directory
            .open(client.principal, endpoint, client.grant, auth)
            .ok_or(StartupError::ClientUnavailable)?;
        Ok(StartupCheck {
            directory,
            endpoint,
            client: (client, stream),
            driver: None,
        })
    }
}
impl<const P: usize, const S: usize> StartupCheck<'_, P, S> {
    /// Apply the usual inventory removal if it arrives between startup stages.
    pub fn unplug(&mut self) -> bool {
        self.directory.unplug(self.endpoint)
    }

    /// The adapter resolves the driver-side endpoint independently. A missing
    /// endpoint, wrong generation or wrong direction cannot reuse the client grant.
    pub fn finish(
        mut self,
        driver: Option<(Endpoint, StreamGrant)>,
        auth: &impl Grants,
    ) -> Result<(), StartupError> {
        let (endpoint, peer) = driver.ok_or(StartupError::DriverUnavailable)?;
        if endpoint != self.endpoint || peer.principal == self.client.0.principal {
            return Err(StartupError::DriverUnavailable);
        }
        let stream = self
            .directory
            .open(peer.principal, endpoint, peer.grant, auth)
            .ok_or(StartupError::DriverUnavailable)?;
        self.driver = Some((peer, stream));
        for (owner, handle) in [self.client, (peer, stream)] {
            if self
                .directory
                .transfer(owner.principal, handle, endpoint.direction, auth)
                != Some(endpoint)
            {
                return Err(StartupError::GrantWithdrawn);
            }
        }
        Ok(())
    }
}
impl<const P: usize, const S: usize> Drop for StartupCheck<'_, P, S> {
    fn drop(&mut self) {
        if let Some((peer, stream)) = self.driver.take() {
            self.directory.close(peer.principal, stream);
        }
        self.directory.close(self.client.0.principal, self.client.1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;
    use mrml_crypto::{LAMPORT_PUBLIC_KEY_BYTES, Sha3_512};
    use mrml_kernel::{ArtifactKind, SignedArtifact, TrustRoot};
    use mrml_package_format::{
        SystemGenerationDigestRecord, SystemGenerationView, encode_system_generation,
    };
    use mrml_runtime::read_file_bounded;
    #[test]
    #[ignore = "requires three independently signed executable fixtures and trusted reference PEs in target/audio-preflight-01"]
    fn signed_executables_and_staged_cleanup() {
        let read = |path: &str| read_file_bounded(path, 2 * 1024 * 1024).unwrap();
        macro_rules! image {
            ($name:literal,$kind:expr,$id:literal) => {
                (
                    concat!("target/audio-preflight-01/", $name, ".signed"),
                    concat!("target/audio-preflight-01/", $name, ".public"),
                    concat!("target/audio-preflight-01/", $name, ".efi"),
                    $kind,
                    $id,
                )
            };
        }
        let inputs = [
            image!(
                "client",
                ArtifactKind::ApplicationImage,
                "org.mrml.app.isolation-probe"
            ),
            image!(
                "capture",
                ArtifactKind::ServiceImage,
                "org.mrml.service.audio-intel-hda"
            ),
            image!(
                "router",
                ArtifactKind::ServiceImage,
                "org.mrml.service.audio-routing"
            ),
            image!(
                "playback",
                ArtifactKind::ServiceImage,
                "org.mrml.service.audio-usb"
            ),
        ];
        let bundles = inputs.map(|(path, ..)| read(path));
        let digests = inputs.map(|(_, _, path, _, _)| Sha3_512::digest(&read(path)));
        let records = core::array::from_fn::<_, 4, _>(|i| SystemGenerationDigestRecord {
            package_id: inputs[i].4,
            version: 1,
            artifact_digest: &digests[i],
        });
        let mut bytes = [0; 512];
        let n = encode_system_generation(11, &records, &mut bytes).unwrap();
        let generation = SystemGenerationView::decode(&bytes[..n]).unwrap();
        let images = core::array::from_fn::<_, 4, _>(|i| {
            let public = read(inputs[i].1);
            assert_eq!(public.len(), LAMPORT_PUBLIC_KEY_BYTES);
            SignedArtifact::decode(&bundles[i])
                .unwrap()
                .verify_executable(
                    &TrustRoot::new(inputs[i].3, Sha3_512::digest(&public), 1),
                    inputs[i].3,
                )
                .unwrap()
        });
        for (direction, index) in [(crate::Direction::Input, 1), (crate::Direction::Output, 3)] {
            let verify = |router, driver| {
                ExecutableRoles::verify(
                    generation,
                    inputs[0].4,
                    inputs[index].4,
                    direction,
                    &images[0],
                    router,
                    driver,
                )
            };
            assert!(verify(&images[index], &images[2]).is_none());
            assert!(verify(&images[2], &images[0]).is_none());
            assert!(verify(&images[2], &images[if index == 1 { 3 } else { 1 }]).is_none());
            let roles = verify(&images[2], &images[index]).unwrap();
            for fault in 0..9 {
                let mut r = Router::<2, 3>::default();
                let endpoint = r.attach(5, direction).unwrap();
                let other = r.attach(6, direction).unwrap();
                struct Permissions {
                    endpoint: Endpoint,
                    other: Endpoint,
                    client_live: Cell<bool>,
                }
                impl Grants for Permissions {
                    fn permits(&self, c: u64, e: Endpoint, g: u64) -> bool {
                        (c == 88 && e == self.other && g == 99)
                            || (e == self.endpoint
                                && ((c == 7 && g == 17 && self.client_live.get())
                                    || (c == 8 && g == 18)))
                    }
                }
                let auth = Permissions {
                    endpoint,
                    other,
                    client_live: Cell::new(true),
                };
                let unrelated = r.open(88, other, 99, &auth).unwrap();
                let client = StreamGrant {
                    principal: 7,
                    grant: 17,
                };
                let driver = StreamGrant {
                    principal: 8,
                    grant: 18,
                };
                let mut pending = roles.preflight(&mut r, endpoint, client, &auth).unwrap();
                match fault {
                    0 => assert_eq!(pending.finish(Some((endpoint, driver)), &auth), Ok(())),
                    1 => assert_eq!(
                        pending.finish(None, &auth),
                        Err(StartupError::DriverUnavailable)
                    ),
                    2 => {
                        assert!(pending.unplug());
                        assert_eq!(
                            pending.finish(Some((endpoint, driver)), &auth),
                            Err(StartupError::DriverUnavailable)
                        )
                    }
                    3 => {
                        auth.client_live.set(false);
                        assert_eq!(
                            pending.finish(Some((endpoint, driver)), &auth),
                            Err(StartupError::GrantWithdrawn)
                        )
                    }
                    4 => drop(pending),
                    5 => assert_eq!(
                        pending.finish(Some((other, driver)), &auth),
                        Err(StartupError::DriverUnavailable)
                    ),
                    6 => assert_eq!(
                        pending.finish(
                            Some((
                                Endpoint {
                                    generation: endpoint.generation + 1,
                                    ..endpoint
                                },
                                driver
                            )),
                            &auth
                        ),
                        Err(StartupError::DriverUnavailable)
                    ),
                    7 => assert_eq!(
                        pending.finish(
                            Some((
                                endpoint,
                                StreamGrant {
                                    principal: driver.principal,
                                    grant: client.grant
                                }
                            )),
                            &auth
                        ),
                        Err(StartupError::DriverUnavailable)
                    ),
                    _ => assert_eq!(
                        pending.finish(Some((endpoint, client)), &auth),
                        Err(StartupError::DriverUnavailable)
                    ),
                }
                assert_eq!(r.streams.iter().flatten().count(), 1);
                assert_eq!(r.transfer(88, unrelated, direction, &auth), Some(other));
            }
        }
    }
}
