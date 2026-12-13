#[test]
fn slot_zero_pair_second_allocation_refusal_scrubs_first_copy() {
    mrml_kvm::check_slot_zero_pair_refusal();
}

#[test]
fn network_host_copy_refusal_returns_original_config_charge() {
    use mrml_crypto::{Shake256, erase_secret_bytes};
    use mrml_kernel::{SIGNED_ARTIFACT_HEADER_BYTES, artifact_statement};

    let kind = ArtifactKind::ServiceImage;
    let [(peer, peer_root), (network, network_root)] = [0xb4, 0xb5].map(|role| {
        let image = hosted_recovery_probe::tests::recovery_service_image_fixture(role);
        let statement = artifact_statement(kind, 1, image.len() as u64, Sha3_512::digest(&image));
        // Fixture-only keys are distinct by role and bound to one exact statement.
        let mut key = vec![0; LAMPORT_PRIVATE_KEY_BYTES];
        let mut derivation = Shake256::new();
        derivation.update(b"MRML hosted Network self-contained image fixture v1");
        derivation.update(&[role]);
        derivation.update(&statement);
        derivation.finalize(&mut key);
        let fixture = hosted_recovery_probe::tests::signed_recovery_payload_with_fixture_key(
            kind, &image, &key,
        );
        erase_secret_bytes(&mut key);
        fixture
    });
    let [peer_pin, network_pin] = [&peer, &network].map(|bytes| {
        let end = SIGNED_ARTIFACT_HEADER_BYTES + LAMPORT_PUBLIC_KEY_BYTES;
        Sha3_512::digest(&bytes[SIGNED_ARTIFACT_HEADER_BYTES..end])
    });
    assert_ne!(peer_pin, network_pin);
    assert!(
        SignedArtifact::decode(&peer)
            .unwrap()
            .verify_executable(&network_root, kind)
            .is_err()
    );

    with_network_charge_fixture_members(
        [(&peer, &peer_root), (&network, &network_root)],
        |images| {
            let records = fixture_pair_records(35, images, RuntimeIsolationPlacement::Microvm);
            let (release, signer) = signed_fixture_release(&records);
            assert_ne!(signer, peer_pin);
            assert_ne!(signer, network_pin);
            (release, signer)
        },
        |owner, files, members, capacity, scratch| {
            let activation = owner.installed_admission().release().active_release();
            let mut original = with_owned_network_fixture(
                owner,
                capacity,
                files,
                members.map(|member| (member.binding, member.package)),
                scratch,
                |original| original,
            )
            .unwrap();
            let issued = original.registrations();
            assert_eq!(original.activation, activation);
            assert!(original.charges_are_live());

            let peer_staging = issued[1 - original.network].0;
            let mut returned =
                mrml_kvm::check_registered_image_refusal(original, peer_staging, |guard| {
                    let member = guard.image();
                    (
                        member.image().object(),
                        member.pages(),
                        member.image().image(),
                    )
                });
            assert_eq!(returned.activation, activation);
            assert_eq!(returned.registrations(), issued);
            assert!(returned.charges_are_live());
            drop(returned);
            for (stage, ram, vcpu) in issued {
                assert!(capacity.memory.ledger.object_pool(stage).is_err());
                assert!(capacity.memory.ledger.object_pool(ram).is_err());
                assert!(
                    capacity
                        .cpu
                        .table
                        .inspect_vcpu_reservation(
                            vcpu,
                            capacity.cpu.capability,
                            capacity.cpu_issuer,
                        )
                        .is_err()
                );
            }
        },
    );
}
