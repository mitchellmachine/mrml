use crate::{
    Component, RustFeatureProfile, RustFeatureSet, RustTargetTriple, TARGET_FAMILIES,
    rust_identifier, split_declaration,
};

#[derive(Default)]
pub(super) struct BuildProfiles {
    feature_sets: Vec<FeatureSetRecord>,
    feature_profiles: Vec<FeatureProfileRecord>,
    extern_profiles: Vec<ExternProfileRecord>,
    target_triples: Vec<TargetTripleRecord>,
}

struct FeatureSetRecord {
    component_id: String,
    targets: String,
    features: String,
}

struct FeatureProfileRecord {
    component_id: String,
    name: String,
    targets: String,
    features: String,
    direct_test_consumer: Option<String>,
}

struct ExternProfileRecord {
    component_id: String,
    package: String,
    consumer_profile: String,
    provider_profile: String,
}

struct TargetTripleRecord {
    component_id: String,
    target: String,
    triple: String,
}

impl BuildProfiles {
    pub(super) fn record(&mut self, fields: &[&str]) -> bool {
        match fields {
            ["feature-set", component, features] => self.feature_sets.push(FeatureSetRecord {
                component_id: (*component).to_owned(),
                targets: "*".to_owned(),
                features: (*features).to_owned(),
            }),
            ["feature-set", component, targets, features] => {
                self.feature_sets.push(FeatureSetRecord {
                    component_id: (*component).to_owned(),
                    targets: (*targets).to_owned(),
                    features: (*features).to_owned(),
                })
            }
            [
                "feature-profile",
                component,
                name,
                targets,
                features,
                consumer @ ..,
            ] if consumer.len() <= 1 => {
                self.feature_profiles.push(FeatureProfileRecord {
                    component_id: (*component).to_owned(),
                    name: (*name).to_owned(),
                    targets: (*targets).to_owned(),
                    features: (*features).to_owned(),
                    direct_test_consumer: consumer.first().map(|id| (*id).to_owned()),
                });
            }
            ["extern-profile", component, package, consumer, provider] => {
                self.extern_profiles.push(ExternProfileRecord {
                    component_id: (*component).to_owned(),
                    package: (*package).to_owned(),
                    consumer_profile: (*consumer).to_owned(),
                    provider_profile: (*provider).to_owned(),
                });
            }
            ["target-triple", component, target, triple] => {
                self.target_triples.push(TargetTripleRecord {
                    component_id: (*component).to_owned(),
                    target: (*target).to_owned(),
                    triple: (*triple).to_owned(),
                })
            }
            _ => return false,
        }
        true
    }

    pub(super) fn apply(self, components: &mut [Component]) -> Result<(), String> {
        for FeatureSetRecord {
            component_id,
            targets,
            features,
        } in self.feature_sets
        {
            let component = components
                .iter_mut()
                .find(|component| component.id == component_id)
                .ok_or_else(|| {
                    format!("RustFeatureComponentMissing {{ component: {component_id} }}")
                })?;
            let action = component.rust_action.as_mut().ok_or_else(|| {
                format!("RustFeatureActionMissing {{ component: {component_id} }}")
            })?;
            let features = split_declaration(&features);
            let targets = if targets == "*" {
                component.targets.clone()
            } else {
                split_declaration(&targets)
            };
            if features.iter().any(|feature| {
                feature == "default" || !component.features.iter().any(|known| known == feature)
            }) || targets.is_empty()
                || targets
                    .iter()
                    .any(|target| !component.targets.iter().any(|known| known == target))
                || action.feature_sets.iter().any(|set| {
                    set.targets
                        .iter()
                        .any(|existing| targets.iter().any(|target| target == existing))
                })
            {
                return Err(format!(
                    "RustFeatureSetInvalid {{ component: {component_id}, features: {} }}",
                    features.join(",")
                ));
            }
            action
                .feature_sets
                .push(RustFeatureSet { targets, features });
        }
        for FeatureProfileRecord {
            component_id,
            name,
            targets,
            features,
            direct_test_consumer,
        } in self.feature_profiles
        {
            if let Some(id) = &direct_test_consumer
                && !components.iter().any(|c| &c.id == id && c.class == "TEST")
            {
                return Err(format!(
                    "InvalidDirectTestConsumer {{ provider: {component_id}, consumer: {id} }}"
                ));
            }
            let component = components
                .iter_mut()
                .find(|component| component.id == component_id)
                .ok_or_else(|| {
                    format!("RustFeatureProfileComponentMissing {{ component: {component_id} }}")
                })?;
            let action = component.rust_action.as_mut().ok_or_else(|| {
                format!("RustFeatureProfileActionMissing {{ component: {component_id} }}")
            })?;
            let features = split_declaration(&features);
            let targets = if targets == "*" {
                component.targets.clone()
            } else {
                split_declaration(&targets)
            };
            if name == "default"
                || !rust_identifier(&name)
                || features.iter().any(|feature| {
                    feature == "default" || !component.features.iter().any(|known| known == feature)
                })
                || targets.is_empty()
                || targets
                    .iter()
                    .any(|target| !TARGET_FAMILIES.contains(&target.as_str()))
                || action.feature_profiles.iter().any(|profile| {
                    profile.name == name && profile.direct_test_consumer != direct_test_consumer
                        || profile.name == name
                            && profile
                                .targets
                                .iter()
                                .any(|existing| targets.iter().any(|target| target == existing))
                })
            {
                return Err(format!(
                    "RustFeatureProfileInvalid {{ component: {component_id}, profile: {name} }}"
                ));
            }
            action.feature_profiles.push(RustFeatureProfile {
                direct_test_consumer,
                name,
                targets,
                features,
            });
        }
        for ExternProfileRecord {
            component_id,
            package,
            consumer_profile,
            provider_profile,
        } in self.extern_profiles
        {
            let component_index = components
                .iter()
                .position(|component| component.id == component_id)
                .ok_or_else(|| {
                    format!("RustExternProfileComponentMissing {{ component: {component_id} }}")
                })?;
            let dependency_profiles = components
                .iter()
                .find(|component| component.cargo_package == package)
                .and_then(|component| component.rust_action.as_ref())
                .map(|action| action.feature_profiles.clone())
                .ok_or_else(|| {
                    format!(
                        "RustExternProfileDependencyMissing {{ component: {component_id}, dependency: {package} }}"
                    )
                })?;
            let component_targets = components[component_index].targets.clone();
            let action = components[component_index]
                .rust_action
                .as_mut()
                .ok_or_else(|| {
                    format!("RustExternProfileActionMissing {{ component: {component_id} }}")
                })?;
            let consumer = action
                .feature_profiles
                .iter()
                .find(|profile| profile.name == consumer_profile)
                .ok_or_else(|| {
                    format!(
                        "RustExternConsumerProfileMissing {{ component: {component_id}, profile: {consumer_profile} }}"
                    )
                })?;
            let external = action
                .externs
                .iter_mut()
                .find(|external| external.package == package)
                .ok_or_else(|| {
                    format!(
                        "RustExternProfileBindingMissing {{ component: {component_id}, dependency: {package} }}"
                    )
                })?;
            if !rust_identifier(&provider_profile)
                || external.provider_profiles.contains_key(&consumer_profile)
                || consumer.targets.iter().any(|target| {
                    component_targets.contains(target)
                        && external.targets.contains(target)
                        && !dependency_profiles.iter().any(|profile| {
                            profile.name == provider_profile && profile.targets.contains(target)
                        })
                })
            {
                return Err(format!(
                    "RustExternProfileInvalid {{ component: {component_id}, dependency: {package}, consumer: {consumer_profile}, provider: {provider_profile} }}"
                ));
            }
            external
                .provider_profiles
                .insert(consumer_profile, provider_profile);
        }
        for TargetTripleRecord {
            component_id,
            target,
            triple,
        } in self.target_triples
        {
            let component = components
                .iter_mut()
                .find(|component| component.id == component_id)
                .ok_or_else(|| {
                    format!("RustTargetTripleComponentMissing {{ component: {component_id} }}")
                })?;
            let action = component.rust_action.as_mut().ok_or_else(|| {
                format!("RustTargetTripleActionMissing {{ component: {component_id} }}")
            })?;
            let valid_pair = matches!(
                (target.as_str(), triple.as_str()),
                ("MRML_NATIVE", "x86_64-unknown-uefi")
            );
            if !valid_pair
                || !component.targets.contains(&target)
                || action
                    .target_triples
                    .iter()
                    .any(|declaration| declaration.target == target)
            {
                return Err(format!(
                    "RustTargetTripleInvalid {{ component: {component_id}, target: {target}, triple: {triple} }}"
                ));
            }
            action
                .target_triples
                .push(RustTargetTriple { target, triple });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::BuildProfiles;

    #[test]
    fn profiles_preserve_default_target_selection_and_validation_order() {
        let mut profiles = BuildProfiles::default();
        assert!(profiles.record(&[
            "target-triple",
            "override",
            "MRML_NATIVE",
            "x86_64-unknown-uefi"
        ]));
        assert!(profiles.record(&["feature-set", "base", "feature"]));
        assert!(!profiles.record(&[
            "feature-profile",
            "base",
            "profile",
            "LINUX",
            "feature",
            "test",
            "extra"
        ]));
        assert_eq!(profiles.feature_sets[0].targets, "*");
        assert_eq!(
            profiles.apply(&mut []),
            Err("RustFeatureComponentMissing { component: base }".into())
        );
    }
}
