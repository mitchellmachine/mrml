//! Audio role selection from an owner-authenticated immutable system generation.
//! These results identify eligible artifacts only. Runtime placement, peer
//! incarnation and stream grants are independently checked by their owners.
use crate::Direction;
use mrml_kernel::{
    ArtifactKind, VerifiedApplicationImage, VerifiedArtifact, bind_verified_application_image,
};
use mrml_package_format::SystemGenerationView;

pub struct ReleaseRoles {
    client: VerifiedApplicationImage,
    router: [u8; 64],
    driver: [u8; 64],
    direction: Direction,
}

impl ReleaseRoles {
    pub fn client(&self) -> VerifiedApplicationImage {
        self.client
    }
    pub fn router_digest(&self) -> &[u8; 64] {
        &self.router
    }
    pub fn driver_digest(&self) -> &[u8; 64] {
        &self.driver
    }
    pub fn direction(&self) -> Direction {
        self.direction
    }
    /// Called by the router only after its local transport has authenticated
    /// the selected peer incarnations. The client identity comes from that
    /// transport. A signed role selection cannot supply the stream grant.
    pub fn open_pcm_stream<const P: usize, const S: usize>(
        &self,
        router: &mut crate::Router<P, S>,
        client: u64,
        endpoint: crate::Endpoint,
        grant: u64,
        auth: &impl crate::Grants,
    ) -> Option<crate::pcm::StreamPort> {
        if endpoint.direction != self.direction {
            return None;
        }
        crate::pcm::StreamPort::open(router, client, endpoint, grant, auth)
    }
    /// Caller supplies the package IDs chosen by owner policy and measurements
    /// from independently verified artifacts. Endpoint discovery is separate.
    pub fn select(
        generation: SystemGenerationView<'_>,
        client_id: &str,
        driver_id: &str,
        direction: Direction,
        client: &VerifiedArtifact,
        router: &VerifiedArtifact,
        driver: &VerifiedArtifact,
    ) -> Option<Self> {
        const ROUTER: &str = "org.mrml.service.audio-routing";
        if (driver_id == "org.mrml.service.audio-nvidia-hda" && direction == Direction::Input)
            || client_id == driver_id
            || client_id == ROUTER
            || driver_id == ROUTER
            || client.digest() == router.digest()
            || client.digest() == driver.digest()
            || router.digest() == driver.digest()
        {
            return None;
        }
        let client = bind_verified_application_image(client_id, generation, client).ok()?;
        for (id, image) in [(ROUTER, router), (driver_id, driver)] {
            let record = generation.package(id)?;
            if image.kind() != ArtifactKind::ServiceImage
                || record.version() != image.version()
                || record.artifact_digest() != image.digest()
            {
                return None;
            }
        }
        Some(Self {
            client,
            router: *router.digest(),
            driver: *driver.digest(),
            direction,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mrml_crypto::{
        LAMPORT_PRIVATE_KEY_BYTES, LAMPORT_PUBLIC_KEY_BYTES, LAMPORT_SIGNATURE_BYTES, Sha3_512,
        lamport_public_key, lamport_sign,
    };
    use mrml_kernel::{TrustRoot, artifact_statement};
    use mrml_package_format::{SystemGenerationDigestRecord, encode_system_generation};
    fn signed(kind: ArtifactKind, version: u64, seed: u8, content: &[u8]) -> VerifiedArtifact {
        let key = [seed; LAMPORT_PRIVATE_KEY_BYTES];
        let mut public = [0; LAMPORT_PUBLIC_KEY_BYTES];
        lamport_public_key(&key, &mut public).unwrap();
        let statement = artifact_statement(
            kind,
            version,
            content.len() as u64,
            Sha3_512::digest(content),
        );
        let mut signature = [0; LAMPORT_SIGNATURE_BYTES];
        lamport_sign(&key, &statement, &mut signature).unwrap();
        TrustRoot::new(kind, Sha3_512::digest(&public), version)
            .verify(version, content, &public, &signature)
            .unwrap()
    }
    #[test]
    fn independently_signed_roles_require_exact_selected_records() {
        let app = signed(ArtifactKind::ApplicationImage, 2, 23, b"client-role");
        let router = signed(ArtifactKind::ServiceImage, 3, 24, b"router-role");
        let driver = signed(ArtifactKind::ServiceImage, 4, 25, b"driver-role");
        let wrong_version = signed(ArtifactKind::ServiceImage, 5, 26, b"driver-role");
        let vm = signed(ArtifactKind::VmImage, 4, 27, b"driver-role");
        let records = [
            ("org.mrml.app.test", &app),
            ("org.mrml.service.audio-intel-hda", &driver),
            ("org.mrml.service.audio-routing", &router),
        ]
        .map(|(package_id, image)| SystemGenerationDigestRecord {
            package_id,
            version: image.version(),
            artifact_digest: image.digest(),
        });
        let mut bytes = [0; 512];
        let n = encode_system_generation(11, &records, &mut bytes).unwrap();
        let generation = SystemGenerationView::decode(&bytes[..n]).unwrap();
        let select = |r, d| {
            ReleaseRoles::select(
                generation,
                records[0].package_id,
                records[1].package_id,
                Direction::Input,
                &app,
                r,
                d,
            )
        };
        let roles = select(&router, &driver).unwrap();
        assert_eq!(roles.client().system_generation(), 11);
        assert_eq!(roles.direction(), Direction::Input);
        assert_eq!(roles.router_digest(), router.digest());
        assert_eq!(roles.driver_digest(), driver.digest());
        struct ClientGrant(crate::Endpoint);
        impl crate::Grants for ClientGrant {
            fn permits(&self, c: u64, e: crate::Endpoint, g: u64) -> bool {
                c == 1 && e == self.0 && g == 7
            }
        }
        let mut directory = crate::Router::<2, 1>::default();
        let input = directory.attach(3, Direction::Input).unwrap();
        let output = directory.attach(3, Direction::Output).unwrap();
        assert!(
            roles
                .open_pcm_stream(&mut directory, 1, output, 7, &ClientGrant(output))
                .is_none()
        );
        assert!(
            roles
                .open_pcm_stream(&mut directory, 1, input, 8, &ClientGrant(input))
                .is_none()
        );
        let mut port = roles
            .open_pcm_stream(&mut directory, 1, input, 7, &ClientGrant(input))
            .unwrap();
        let pcm = port
            .capture(
                &mut directory,
                1,
                &crate::pcm::header(Direction::Input, 1),
                &ClientGrant(input),
                |e, p| {
                    assert_eq!(e, input);
                    p.fill(19);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(pcm, [19; 192]);
        assert!(select(&driver, &router).is_none());
        assert!(select(&router, &wrong_version).is_none());
        assert!(select(&router, &vm).is_none());
        assert!(select(&router, &router).is_none());
    }
}
