use mrml_audio_routing::{
    Direction::{Input, Output},
    Endpoint, Grants, Router,
};

struct FixtureGrants {
    grants: [(u64, Endpoint, u64); 3],
    capture: bool,
    secondary_output: core::cell::Cell<bool>,
}
impl Grants for FixtureGrants {
    fn permits(&self, client: u64, e: Endpoint, g: u64) -> bool {
        (self.capture || e.direction != Input)
            && (g != 12 || self.secondary_output.get())
            && self.grants.contains(&(client, e, g))
    }
}
use mrml_audio_routing::protocol::{ControlGrants, Reply, Request, dispatch};
impl ControlGrants for FixtureGrants {
    fn inspect(&self, client: u64, grant: u64) -> bool {
        client == 1 && grant == 21
    }
    fn select_default(&self, client: u64, _: Endpoint, grant: u64) -> bool {
        client == 1 && grant == 22
    }
}
pub fn exercise(seed: u32) -> Option<u32> {
    let mut router = Router::<4, 3>::default();
    let main = router.attach(3, Output)?;
    let secondary = router.attach(4, Output)?;
    let mic = router.attach(3, Input)?;
    let other = router.attach(5, Input)?;
    let mut auth = FixtureGrants {
        grants: [(1, main, 11), (2, secondary, 12), (2, other, 13)],
        capture: true,
        secondary_output: core::cell::Cell::new(true),
    };
    for (port, direction, expected) in [
        (3, Input, Some(mic)),
        (3, Output, Some(main)),
        (4, Input, None),
        (5, Output, None),
    ] {
        let request = Request::decode(&[1, 6, port, 0, direction as u8])?;
        if dispatch(&mut router, 1, 21, request, &auth) != Some(Reply::Endpoint(expected)) {
            return None;
        }
    }
    if router.enumerate().count() != 4
        || dispatch(&mut router, 1, 21, Request::SetDefault(other), &auth).is_some()
        || dispatch(&mut router, 1, 22, Request::SetDefault(other), &auth) != Some(Reply::Applied)
        || dispatch(&mut router, 1, 21, Request::GetDefault(Input), &auth)
            != Some(Reply::Endpoint(Some(other)))
        || dispatch(&mut router, 1, 21, Request::Open(other), &auth).is_some()
        || router.default_for(Output) != Some(main)
        || router.default_for(Input) != Some(other)
        || Endpoint::decode(&other.encode()) != Some(other)
        || router.open(1, other, 11, &auth).is_some()
    {
        return None;
    }
    let a = router.open(1, main, 11, &auth)?;
    let b = router.open(2, secondary, 12, &auth)?;
    let c = router.open(2, other, 13, &auth)?;
    if router.transfer(1, c, Input, &auth).is_some()
        || router.transfer(2, c, Output, &auth).is_some()
    {
        return None;
    }
    let samples = router.capture_period(2, c, &auth, |endpoint, samples| {
        if endpoint != other {
            return None;
        }
        for (i, sample) in samples.iter_mut().enumerate() {
            *sample = (seed as i16).wrapping_add(i as i16);
        }
        Some(())
    })?;
    let mut checksum = 0u32;
    router.play_period(1, a, &auth, &samples, |endpoint, data| {
        if endpoint != main {
            return None;
        }
        for v in data {
            checksum = checksum.wrapping_add(*v as u32)
        }
        Some(())
    })?;
    router.play_period(2, b, &auth, &samples, |endpoint, data| {
        (endpoint == secondary && *data == samples).then_some(())
    })?;
    if router
        .play_period(2, b, &auth, &samples, |_, _| {
            auth.secondary_output.set(false);
            Some(())
        })
        .is_some()
    {
        return None;
    }
    auth.secondary_output.set(true);
    if router.transfer(2, b, Output, &auth).is_some() {
        return None;
    }
    auth.capture = false;
    if router.transfer(2, c, Input, &auth).is_some() {
        return None;
    }
    auth.capture = true;
    if router.transfer(2, c, Input, &auth).is_some() {
        return None;
    }
    let fresh = router.open(2, other, 13, &auth)?;
    if !router.unplug(other)
        || router.default_for(Input) != Some(mic)
        || router.transfer(2, fresh, Input, &auth).is_some()
        || router.default_for(Output) != Some(main)
        || router.open(2, mic, 13, &auth).is_some()
        || !router.close(1, a)
        || router.close(2, b)
    {
        return None;
    }
    Some(checksum)
}
