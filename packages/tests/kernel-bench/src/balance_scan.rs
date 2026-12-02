use core::hint::black_box;
use mrml_kernel::{PeriodicBalancer, SchedulerLoad};
use mrml_runtime::{Instant, mrml_println};

const GROUP: usize = 64;
const GROUPS: usize = 2048;

fn run<const N: usize>(label: &str, local: usize, remote: usize, empty_stride: usize, due: bool) {
    let mut loads = [SchedulerLoad::new(remote, remote, 8).unwrap(); N];
    for i in 1..N {
        if empty_stride != 0 && i % empty_stride == 0 {
            loads[i] = SchedulerLoad::new(0, 0, 8).unwrap();
        }
    }
    loads[0] = SchedulerLoad::new(local, local, 8).unwrap();
    let interval = if due { 1 } else { u64::MAX };
    // Independent expected rotation in CPU order, including each target's load.
    let best = loads[1..]
        .iter()
        .filter(|v| local >= v.runnable() + 2)
        .map(|v| (v.runnable(), v.occupied()))
        .min();
    let winners: std::vec::Vec<_> = (1..N)
        .filter(|&i| due && best == Some((loads[i].runnable(), loads[i].occupied())))
        .collect();
    let mut policy = PeriodicBalancer::<N>::new(0, interval).unwrap();
    for tick in 1..=2 * N {
        let expected = (!winners.is_empty()).then(|| winners[(tick - 1) % winners.len()]);
        let actual = policy.poll(tick as u64, 0, &loads).unwrap();
        assert_eq!(
            actual.map(|target| (target.cpu(), target.load())),
            expected.map(|i| (i, loads[i]))
        );
    }

    let mut samples = std::vec::Vec::with_capacity(GROUPS);
    let mut tick = (2 * N) as u64;
    let mut sum = 0_u64;
    for g in 0..GROUPS + 128 {
        let start = Instant::now();
        for _ in 0..GROUP {
            tick += 1;
            let picked = policy.poll(tick, 0, black_box(&loads)).unwrap();
            sum += black_box(picked).map_or(0, |target| target.cpu() as u64 + 1);
        }
        let ns = start.elapsed().as_nanos();
        if g >= 128 {
            samples.push(ns);
        }
    }
    let expected_sum = if winners.is_empty() {
        0
    } else {
        (2 * N..tick as usize)
            .map(|i| winners[i % winners.len()] as u64 + 1)
            .sum()
    };
    assert_eq!(sum, expected_sum);
    let elapsed: u128 = samples.iter().sum();
    samples.sort_unstable();
    let percentile = |p: usize| samples[(GROUPS * p).div_ceil(100) - 1] * 1000 / GROUP as u128;
    // Measure single calls separately so clock reads cannot affect throughput.
    let mut single = std::vec::Vec::with_capacity(16384);
    for _ in 0..16384 {
        tick += 1;
        let start = Instant::now();
        let target = black_box(policy.poll(tick, 0, black_box(&loads)).unwrap());
        single.push(start.elapsed().as_nanos());
        let expected = (!winners.is_empty()).then(|| winners[(tick as usize - 1) % winners.len()]);
        assert_eq!(target.map(|t| t.cpu()), expected);
    }
    single.sort_unstable();
    mrml_println!(
        "BALANCE cpus={} case={} polls={} p50_ps={} p99_ps={} polls_s={} check={} single50_ns={} single99_ns={}",
        N,
        label,
        GROUPS * GROUP,
        percentile(50),
        percentile(99),
        GROUPS as u128 * GROUP as u128 * 1_000_000_000 / elapsed,
        sum,
        single[(single.len() * 50).div_ceil(100) - 1],
        single[(single.len() * 99).div_ceil(100) - 1]
    );
}

fn topology<const N: usize>() {
    run::<N>("idle", 0, 1, 0, true);
    run::<N>("mostly_empty", 4, 0, 0, true);
    run::<N>("mixed", 4, 1, 4, true);
    run::<N>("all_busy", 4, 1, 0, true);
    run::<N>("not_due", 4, 1, 0, false);
}

#[test]
#[ignore = "paired release-mode periodic CPU selection measurements"]
fn balance_scan() {
    let mut floor = std::vec::Vec::with_capacity(16384);
    for _ in 0..16384 {
        let now = Instant::now();
        black_box(());
        floor.push(now.elapsed().as_nanos());
    }
    floor.sort_unstable();
    mrml_println!(
        "CLOCK p50_ns={} p99_ns={}",
        floor[(floor.len() * 50).div_ceil(100) - 1],
        floor[(floor.len() * 99).div_ceil(100) - 1]
    );
    topology::<2>();
    topology::<8>();
    topology::<256>();
}
