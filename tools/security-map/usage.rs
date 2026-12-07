use std::io;
use std::ops::RangeInclusive;

use crate::Result;

const SOL_STANDARD_RATES: [f64; 3] = [50.0, 5.0, 250.0];

pub fn token_range(characters: u64) -> RangeInclusive<u64> {
    characters.div_ceil(5)..=characters.div_ceil(2)
}

/// The cached count is a subset of total input.
pub fn credits([input, cached, output]: [u64; 3], rates: [f64; 3]) -> f64 {
    let uncached = input - cached;
    uncached as f64 / 1_000_000.0 * rates[0]
        + cached as f64 / 1_000_000.0 * rates[1]
        + output as f64 / 1_000_000.0 * rates[2]
}

pub fn one_read_credits(tokens: u64) -> f64 {
    credits([tokens, 0, 0], SOL_STANDARD_RATES)
}

pub struct WeeklyCalibration {
    points_per_weighted_credit: f64,
}

impl WeeklyCalibration {
    pub fn parse(record: &str) -> Result<Self> {
        let fields: Vec<_> = record.split_whitespace().collect();
        let [input, cached, output, before, after] = fields.as_slice() else {
            return Err("expected total input, cached input, output, weekly percent used before, and weekly percent used after".into());
        };
        // Avoid reflecting private measurements in errors or diagnostics.
        let count = |value: &str| {
            value
                .parse::<u64>()
                .map_err(|_| "invalid measured token count")
        };
        let percent = |value: &str| {
            value
                .parse::<f64>()
                .map_err(|_| "invalid weekly percent used")
        };
        let (input, cached, output) = (count(input)?, count(cached)?, count(output)?);
        let (before, after) = (percent(before)?, percent(after)?);
        if cached > input || (input == 0 && output == 0) {
            return Err("calibration requires a nonzero measured workload with cached input at most total input".into());
        }
        if !(before.is_finite()
            && after.is_finite()
            && 0.0 <= before
            && before < after
            && after < 100.0)
        {
            return Err(
                "weekly percent used must increase within the same window and stay below 100"
                    .into(),
            );
        }
        let workload = credits([input, cached, output], SOL_STANDARD_RATES);
        Ok(Self {
            points_per_weighted_credit: (after - before) / workload,
        })
    }

    pub fn from_stdin() -> Result<Self> {
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        Self::parse(&line)
    }

    pub fn points(&self, weighted_credits: f64) -> f64 {
        weighted_credits * self.points_per_weighted_credit
    }
}

pub fn report_scenario(calibration: Option<&WeeklyCalibration>) -> String {
    let mut output = String::from(
        "## GPT-6 Sol Standard usage scenarios\n\n\
         **One uncached read.** Pretend each selected Rust file enters the model once as uncached input. The source-token range is the ceiling of characters divided by five to the ceiling of characters divided by two. It is a heuristic. The purchase-credit range models eligible personal Codex overage for that source input only. A real task can include repeated reads, prompts, history, tool results, cache hits, reasoning, and output. The total is calculated from the aggregate character count. It can differ from the sum of rounded rows.\n\n\
         Personal Codex Standard rates verified 2026-12-07 are 50 credits per million uncached input tokens, 5 for cached input, and 250 for output. [OpenAI personal Codex rate card](https://learn.chatgpt.com/docs/pricing?codex-pricing-plans=individual#token-rates)\n\n\
         **Pro 500 weekly included usage.** OpenAI publishes no fixed token or credit denominator for this meter. ",
    );
    if calibration.is_some() {
        output.push_str(
            "Locally calibrated. Weekly percentage points are a linear projection from one comparable, isolated GPT-6 Sol Standard run within the same reset window. The model multiplies its observed meter change by the scenario's weighted workload divided by that run's weighted workload. Purchased-credit rates are used as weights. Meter rounding, workload differences and metering behavior can make the result inaccurate. Large projections can exceed 100 points and do not imply the task can fit within a weekly allowance. The private token counts and meter readings are omitted.\n\n",
        );
    } else {
        output.push_str(
            "Uncalibrated. Weekly percentage points are unavailable. Run this command locally after measuring an isolated comparable GPT-6 Sol Standard run within one weekly reset window:\n\n\
             ~~~sh\n./mrml-security-map report HEAD --calibrate-weekly\n~~~\n\n\
             Enter one line with five space-separated values: total input tokens, cached input tokens, output tokens, weekly percent used before, and weekly percent used after. Use the same meter and exclude all other work. Keep the generated local projection private.\n\n\
             **Hypothetical example only.** An isolated run with 100,000 input tokens, of which 40,000 were cached, and 20,000 output tokens has a weighted workload of 8.2 credits. If the weekly meter moved from 18 to 20 percent used, another comparable workload half that size would project to one weekly percentage point. This example supplies no estimate for your account.\n\n",
        );
    }
    output
}

pub fn estimate_columns(characters: u64, calibration: Option<&WeeklyCalibration>) -> String {
    let tokens = token_range(characters);
    let low = one_read_credits(*tokens.start());
    let high = one_read_credits(*tokens.end());
    let weekly = calibration.map_or_else(
        || "Uncalibrated".to_owned(),
        |calibration| {
            format!(
                "{:.2}–{:.2}",
                calibration.points(low),
                calibration.points(high)
            )
        },
    );
    format!(
        "{}–{} | {low:.3}–{high:.3} | {weekly}",
        tokens.start(),
        tokens.end()
    )
}
