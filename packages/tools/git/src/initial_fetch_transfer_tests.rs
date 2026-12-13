use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TransferRefusal {
    WrongParent,
    WrongPlan,
    UnconfirmedBinding,
}

struct FixtureAdmission<'p, 'objects> {
    parent: (u64, u64),
    plan: &'p InitialFetchMetadata<'objects>,
}

// The fixture owns the anchor for this entire reservation. Only this value
// owns the parent and the verified child. Neither handle is exported.
struct VerifiedFixtureStage<'anchor, 'p, 'objects> {
    anchor: &'anchor DirectoryCapability,
    parent: DirectoryCapability,
    stage: DirectoryCapability,
    binding_valid: bool,
    plan: &'p InitialFetchMetadata<'objects>,
}

struct AcceptedFixtureStage<'anchor, 'p, 'objects>(VerifiedFixtureStage<'anchor, 'p, 'objects>);

fn live_identity(directory: &DirectoryCapability) -> Result<(u64, u64), TransferRefusal> {
    let metadata = directory
        .metadata()
        .map_err(|_| TransferRefusal::UnconfirmedBinding)?;
    if metadata.links == 0 || metadata.inode == 0 {
        return Err(TransferRefusal::UnconfirmedBinding);
    }
    Ok((metadata.device, metadata.inode))
}

impl<'anchor, 'p, 'objects> VerifiedFixtureStage<'anchor, 'p, 'objects> {
    fn confirm_binding(&self) -> Result<(u64, u64), TransferRefusal> {
        let held_parent = live_identity(&self.parent)?;
        let named_parent = self
            .anchor
            .open_directory("owner")
            .map_err(|_| TransferRefusal::UnconfirmedBinding)?;
        let named_stage = named_parent
            .open_directory("metadata-stage")
            .map_err(|_| TransferRefusal::UnconfirmedBinding)?;
        if live_identity(&named_parent)? != held_parent
            || live_identity(&named_stage)? != live_identity(&self.stage)?
        {
            return Err(TransferRefusal::UnconfirmedBinding);
        }
        Ok(held_parent)
    }

    fn accept(
        mut self,
        admitted: &FixtureAdmission<'p, 'objects>,
    ) -> Result<AcceptedFixtureStage<'anchor, 'p, 'objects>, (TransferRefusal, Self)> {
        if !self.binding_valid {
            return Err((TransferRefusal::UnconfirmedBinding, self));
        }
        let identity = match self.confirm_binding() {
            Ok(identity) => identity,
            Err(error) => {
                self.binding_valid = false;
                return Err((error, self));
            }
        };
        if identity != admitted.parent {
            return Err((TransferRefusal::WrongParent, self));
        }
        // Admit the exact immutable plan borrowed in this fixture invocation.
        // A matching head/tree/count alone would omit the advertised refs.
        if !core::ptr::eq(self.plan, admitted.plan) {
            return Err((TransferRefusal::WrongPlan, self));
        }
        Ok(AcceptedFixtureStage(self))
    }
}

impl VerifiedFixtureStage<'_, '_, '_> {
    fn withdraw_only(self) -> Result<(), Self> {
        if self.confirm_binding().is_err()
            || withdraw_fixture(&self.parent, &self.stage, self.plan).is_err()
            || self.parent.read_directory_complete(0).is_err()
        {
            return Err(self);
        }
        Ok(())
    }
}

impl AcceptedFixtureStage<'_, '_, '_> {
    fn withdraw(self) -> Result<InitialFetchReadbackEvidence, Self> {
        let evidence = InitialFetchReadbackEvidence {
            head: self.0.plan.head(),
            tree: self.0.plan.tree(),
            object_count: 6,
        };
        self.0.withdraw_only().map_err(Self)?;
        Ok(evidence)
    }
}

fn verify_fixture_stage<'anchor, 'p, 'objects>(
    anchor: &'anchor DirectoryCapability,
    parent: DirectoryCapability,
    plan: &'p InitialFetchMetadata<'objects>,
) -> VerifiedFixtureStage<'anchor, 'p, 'objects> {
    let stage = create_private_child(&parent, "metadata-stage").unwrap();
    populate_fixture(&parent, &stage, plan, |_, file, maximum| {
        read_open_file_bounded(file, maximum)
    })
    .unwrap();
    VerifiedFixtureStage {
        anchor,
        parent,
        stage,
        binding_valid: true,
        plan,
    }
}

#[test]
fn verified_stage_handoff_keeps_custody_on_refusal() {
    let (refs, objects, tree) = super::super::tests::fixture();
    let plan = InitialFetchMetadata::prepare(&refs, &objects, tree).unwrap();
    let mut different_refs = refs.clone();
    different_refs.refs.push(crate::RemoteRef {
        name: "refs/heads/extra".into(),
        id: plan.head(),
    });
    let different_plan = InitialFetchMetadata::prepare(&different_refs, &objects, tree).unwrap();

    let path = join_path(
        &temporary_directory(),
        &mrml_runtime::mrml_format!("initial-fetch-transfer-{}", process_id()),
    );
    create_new_directory(&path).unwrap();
    let anchor = DirectoryCapability::open_root(&path).unwrap();
    let parent = create_private_child(&anchor, "owner").unwrap();
    let other = create_private_child(&anchor, "other").unwrap();
    let parent_identity = live_identity(&parent).unwrap();
    let verified = verify_fixture_stage(&anchor, parent, &plan);
    let stage_identity = live_identity(&verified.stage).unwrap();
    let wrong_parent = FixtureAdmission {
        parent: live_identity(&other).unwrap(),
        plan: &plan,
    };
    let Err((TransferRefusal::WrongParent, verified)) = verified.accept(&wrong_parent) else {
        panic!("wrong caller must return the original custody");
    };
    assert_eq!(live_identity(&verified.stage), Ok(stage_identity));
    let wrong_plan = FixtureAdmission {
        parent: parent_identity,
        plan: &different_plan,
    };
    let Err((TransferRefusal::WrongPlan, verified)) = verified.accept(&wrong_plan) else {
        panic!("different plan must return the original custody");
    };

    let admitted = FixtureAdmission {
        parent: parent_identity,
        plan: &plan,
    };
    // Temporarily move only the private fixture parent within its own anchor.
    // The handles stay live but the required name no longer resolves to them.
    anchor
        .rename_child_to("owner", &anchor, "paused-owner")
        .unwrap();
    let Err((TransferRefusal::UnconfirmedBinding, verified)) = verified.accept(&admitted) else {
        panic!("unconfirmed parent must return the original custody");
    };
    assert_eq!(live_identity(&verified.parent), Ok(parent_identity));
    assert_eq!(live_identity(&verified.stage), Ok(stage_identity));
    anchor
        .rename_child_to("paused-owner", &anchor, "owner")
        .unwrap();

    let Err((TransferRefusal::UnconfirmedBinding, verified)) = verified.accept(&admitted) else {
        panic!("restoring the name must not revive lost readiness");
    };
    assert!(verified.withdraw_only().is_ok());
    let verified = verify_fixture_stage(&anchor, anchor.open_directory("owner").unwrap(), &plan);
    let stage_identity = live_identity(&verified.stage).unwrap();
    let Ok(accepted) = verified.accept(&admitted) else {
        panic!("the original owner and verified plan must be accepted");
    };
    assert_eq!(live_identity(&accepted.0.stage), Ok(stage_identity));
    let Ok(evidence) = accepted.withdraw() else {
        panic!("the accepted owner must confirm withdrawal");
    };
    assert_eq!(
        evidence,
        InitialFetchReadbackEvidence {
            head: plan.head(),
            tree,
            object_count: 6
        }
    );
    assert!(
        anchor
            .open_directory("owner")
            .unwrap()
            .read_directory_complete(0)
            .unwrap()
            .is_empty()
    );
    drop((other, anchor));
    remove_dir_all(&path).unwrap();
}
