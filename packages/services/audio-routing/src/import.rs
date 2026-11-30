//! Read-only preflight over the owner's selected task-local PCM capabilities.
//! A successful check does not delegate the capability or install an IPC edge.
use crate::{Direction, Endpoint, Grants};
use mrml_kernel::{Capability, CapabilitySpace, ObjectId, TaskId, TaskRuntime};

pub struct ImportSource<'a, const C: usize> {
    space: &'a CapabilitySpace<C>,
    principal: u64,
    object: ObjectId,
}

impl<'a, const C: usize> ImportSource<'a, C> {
    /// The supervisor supplies the authenticated logical principal and its
    /// selected directional PCM object independently of the candidate handle.
    pub fn resolve<const T: usize>(
        runtime: &'a TaskRuntime<T, C>,
        task: TaskId,
        principal: u64,
        object: ObjectId,
    ) -> Option<Self> {
        Some(Self {
            space: runtime.capabilities(task).ok()?,
            principal,
            object,
        })
    }
}

pub struct ImportPreflight<'a, const C: usize> {
    endpoint: Endpoint,
    sources: [ImportSource<'a, C>; 2],
}

impl<'a, const C: usize> ImportPreflight<'a, C> {
    pub fn new(
        endpoint: Endpoint,
        client: ImportSource<'a, C>,
        driver: ImportSource<'a, C>,
    ) -> Option<Self> {
        if endpoint.generation == 0
            || client.principal == driver.principal
            || core::ptr::eq(client.space, driver.space)
        {
            return None;
        }
        Some(Self {
            endpoint,
            sources: [client, driver],
        })
    }
}

impl<const C: usize> Grants for ImportPreflight<'_, C> {
    fn permits(&self, principal: u64, endpoint: Endpoint, grant: u64) -> bool {
        if self.endpoint != endpoint {
            return false;
        }
        let rights = match endpoint.direction {
            Direction::Input => mrml_kernel::Rights::READ,
            Direction::Output => mrml_kernel::Rights::WRITE,
        };
        self.sources.iter().any(|source| {
            source.principal == principal
                && source
                    .space
                    .authorize_exact(Capability::from_token(grant), rights)
                    == Ok(source.object)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mrml_kernel::Rights;

    #[test]
    fn both_sources_require_the_original_exact_directional_grant() {
        let ep = Endpoint {
            port: 2,
            generation: 5,
            direction: Direction::Input,
        };
        let mut a = CapabilitySpace::<4>::new();
        let mut b = CapabilitySpace::<4>::new();
        let client = a.insert(ObjectId(10), Rights::READ).unwrap();
        let wrong = b.insert(ObjectId(12), Rights::READ).unwrap();
        let broad = b
            .insert(ObjectId(11), Rights::READ.union(Rights::WRITE))
            .unwrap();
        let driver = b.insert(ObjectId(11), Rights::READ).unwrap();
        for revoked in [false, true] {
            if revoked {
                b.revoke(driver).unwrap();
            }
            let auth = ImportPreflight::new(
                ep,
                ImportSource {
                    space: &a,
                    principal: 3,
                    object: ObjectId(10),
                },
                ImportSource {
                    space: &b,
                    principal: 4,
                    object: ObjectId(11),
                },
            )
            .unwrap();
            assert!(auth.permits(3, ep, client.token()));
            assert_eq!(auth.permits(4, ep, driver.token()), !revoked);
            assert!(!auth.permits(4, ep, wrong.token()));
            assert!(!auth.permits(4, ep, broad.token()));
            assert!(!auth.permits(
                3,
                Endpoint {
                    direction: Direction::Output,
                    ..ep
                },
                client.token()
            ));
        }
    }
}
