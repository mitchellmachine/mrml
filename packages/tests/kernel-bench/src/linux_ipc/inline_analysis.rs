//! Arithmetic over caller-supplied archives of one-shot Linux IPC observations.
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;

const SAMPLE_HEADER: &str = concat!(
    "repeat,sample,ping_cpu,pong_cpu,rtt_ns,pair_ns,",
    "ping_voluntary,ping_involuntary,pong_voluntary,pong_involuntary,",
    "ping_runtime_ns,pong_runtime_ns"
);
const BLOCK_HEADER: &str = "repeat,ping_cpu,pong_cpu,samples,wall_ns";
const MAX_SAMPLES_BYTES: u64 = 1 << 20;
const MAX_BLOCKS_BYTES: u64 = 1 << 16;

pub(super) fn command(args: &[String]) -> io::Result<()> {
    let [samples, blocks] = args else {
        return Err(io::Error::other(
            "expected inline-analysis SAMPLES.csv BLOCKS.csv",
        ));
    };
    let samples = read_archive(samples, MAX_SAMPLES_BYTES)?;
    let blocks = read_archive(blocks, MAX_BLOCKS_BYTES)?;
    print!("{}", summarize(&samples, &blocks)?);
    Ok(())
}

fn read_archive(path: &str, limit: u64) -> io::Result<String> {
    // Linux x86-64 O_NONBLOCK prevents a FIFO open from waiting for a writer.
    const O_NONBLOCK: i32 = 0o4000;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(path)?;
    require(
        file.metadata()?.is_file(),
        "archive input must be a regular file",
    )?;
    let mut text = String::new();
    file.take(limit + 1).read_to_string(&mut text)?;
    require(text.len() as u64 <= limit, "archive exceeds its byte limit")?;
    Ok(text)
}

fn require(condition: bool, reason: &'static str) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(io::Error::other(reason))
    }
}

fn fields<const N: usize>(row: &str) -> io::Result<[u64; N]> {
    let mut fields = row.split(',');
    let mut values = [0; N];
    for value in &mut values {
        *value = fields
            .next()
            .ok_or_else(|| io::Error::other("short row"))?
            .parse()
            .map_err(|_| io::Error::other("expected unsigned integer"))?;
    }
    require(fields.next().is_none(), "extra column")?;
    Ok(values)
}

#[derive(Default)]
struct Placement {
    repeat: u64,
    rtt_ns: Vec<u64>,
    pair_ns: Vec<u64>,
    voluntary: u128,
    involuntary: u128,
    wall_ns: u128,
}

fn summarize(samples: &str, blocks: &str) -> io::Result<String> {
    let mut samples = samples.lines();
    let mut blocks = blocks.lines();
    require(samples.next() == Some(SAMPLE_HEADER), "wrong sample header")?;
    require(blocks.next() == Some(BLOCK_HEADER), "wrong block header")?;

    let mut placements: BTreeMap<(u16, u16), Placement> = BTreeMap::new();
    for block in blocks {
        let [repeat, ping_cpu, pong_cpu, count, wall_ns] = fields(block)?;
        require(count > 0 && wall_ns > 0, "empty block or zero wall time")?;
        let cpu = |value| u16::try_from(value).map_err(|_| io::Error::other("invalid CPU number"));
        let placement = placements
            .entry((cpu(ping_cpu)?, cpu(pong_cpu)?))
            .or_default();
        require(
            repeat == placement.repeat + 1,
            "nonconsecutive placement repeat",
        )?;
        placement.repeat = repeat;
        let mut pair_total = 0u128;
        for sample in 1..=count {
            let row = samples
                .next()
                .ok_or_else(|| io::Error::other("missing sample"))?;
            let [
                row_repeat,
                row_sample,
                row_ping,
                row_pong,
                rtt,
                pair,
                ping_v,
                ping_i,
                pong_v,
                pong_i,
                _,
                _,
            ] = fields(row)?;
            require(
                [row_repeat, row_sample, row_ping, row_pong]
                    == [repeat, sample, ping_cpu, pong_cpu],
                "sample order or placement disagrees with block",
            )?;
            require(rtt > 0 && rtt <= pair, "invalid sample interval")?;
            pair_total += u128::from(pair);
            placement.rtt_ns.push(rtt);
            placement.pair_ns.push(pair);
            placement.voluntary += u128::from(ping_v) + u128::from(pong_v);
            placement.involuntary += u128::from(ping_i) + u128::from(pong_i);
        }
        require(
            pair_total <= u128::from(wall_ns),
            "serial pair intervals exceed block wall time",
        )?;
        placement.wall_ns += u128::from(wall_ns);
    }
    require(!placements.is_empty(), "missing block")?;
    require(samples.next().is_none(), "trailing sample")?;

    let mut report = String::new();
    for ((ping_cpu, pong_cpu), mut placement) in placements {
        placement.rtt_ns.sort_unstable();
        placement.pair_ns.sort_unstable();
        let count = placement.rtt_ns.len();
        let rank = |samples: &[u64], pct: usize| samples[(count * pct).div_ceil(100) - 1];
        let wall_s = placement.wall_ns as f64 / 1e9;
        let switches = placement.voluntary + placement.involuntary;
        writeln!(
            report,
            "offline-analysis ping_cpu={ping_cpu} pong_cpu={pong_cpu} blocks={} pairs={count} wall_ns={} rtt_p50_ns={} rtt_p99_ns={} pair_p50_ns={} pair_p99_ns={} pairs_s={:.2} voluntary={} involuntary={} switches_pair={:.6} switches_s={:.2}",
            placement.repeat,
            placement.wall_ns,
            rank(&placement.rtt_ns, 50),
            rank(&placement.rtt_ns, 99),
            rank(&placement.pair_ns, 50),
            rank(&placement.pair_ns, 99),
            count as f64 / wall_s,
            placement.voluntary,
            placement.involuntary,
            switches as f64 / count as f64,
            switches as f64 / wall_s,
        )
        .expect("writing to String");
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_archive() -> String {
        format!(
            "{SAMPLE_HEADER}\n1,1,2,2,300,800,1,0,2,0,5,6\n\
             1,2,2,2,100,900,0,1,0,0,5,6\n2,1,2,2,200,700,0,0,0,2,5,6\n"
        )
    }

    fn block_archive() -> String {
        format!("{BLOCK_HEADER}\n1,2,2,2,3000\n2,2,2,1,1000\n")
    }

    #[test]
    fn pools_samples_and_uses_block_wall_for_rates() {
        let report = summarize(&sample_archive(), &block_archive()).unwrap();
        assert_eq!(
            report,
            concat!(
                "offline-analysis ping_cpu=2 pong_cpu=2 blocks=2 pairs=3 wall_ns=4000 ",
                "rtt_p50_ns=200 rtt_p99_ns=300 pair_p50_ns=800 pair_p99_ns=900 ",
                "pairs_s=750000.00 voluntary=3 involuntary=3 switches_pair=2.000000 ",
                "switches_s=1500000.00\n"
            )
        );
    }

    #[test]
    fn rejects_missing_reordered_or_inconsistent_observations() {
        let samples = sample_archive();
        let blocks = block_archive();
        assert!(
            summarize(
                samples
                    .lines()
                    .take(3)
                    .collect::<Vec<_>>()
                    .join("\n")
                    .as_str(),
                &blocks
            )
            .is_err()
        );
        assert!(summarize(&samples.replace("1,2,2,2,100", "1,1,2,2,100"), &blocks).is_err());
        assert!(summarize(&samples.replace("100,900", "901,900"), &blocks).is_err());
        assert!(summarize(&samples.replace("2,1,2,2,200", "2,1,2,3,200"), &blocks).is_err());
        assert!(summarize(&samples, &blocks.replace("2,2,2,1,1000", "1,2,2,1,1000")).is_err());
        assert!(summarize(&samples, &blocks.replace("3000", "1600")).is_err());
        assert!(summarize(&format!("{samples}3,1,2,2,1,2,0,0,0,0,0,0\n"), &blocks).is_err());
    }
}
