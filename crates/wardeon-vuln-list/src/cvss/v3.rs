// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! CVSS 3.0 and 3.1: <https://www.first.org/cvss/v3.1/specification-document>,
//! section 7.1.

use super::Metrics;

pub fn score(m: &Metrics<'_>) -> Option<u8> {
    let of = |name, values, numbers: &[f64]| numbers.get(m.of(name, values)?).copied();
    let changed = m.of("S", "UC")? == 1;
    let vector = of("AV", "NALP", &[0.85, 0.62, 0.55, 0.2])?;
    let complexity = of("AC", "LH", &[0.77, 0.44])?;
    let privileges = if changed {
        [0.85, 0.68, 0.5]
    } else {
        [0.85, 0.62, 0.27]
    };
    let privileges = of("PR", "NLH", &privileges)?;
    let interaction = of("UI", "NR", &[0.85, 0.62])?;
    let lost = |name| of(name, "HLN", &[0.56, 0.22, 0.0]);
    let kept = (1.0 - lost("C")?) * (1.0 - lost("I")?) * (1.0 - lost("A")?);
    let lost = 1.0 - kept;
    let impact = if changed {
        7.52 * (lost - 0.029) - 3.25 * (lost - 0.02).powi(15)
    } else {
        6.42 * lost
    };
    if impact <= 0.0 {
        return Some(0);
    }
    let exploited = 8.22 * vector * complexity * privileges * interaction;
    let all = (impact + exploited) * if changed { 1.08 } else { 1.0 };
    Some(up(all.min(10.0)))
}

/// The next tenth up, as 3.1 says it: what a processor makes of 4.02 may be a
/// little more, and is not 4.1.
fn up(score: f64) -> u8 {
    let n = (score * 100_000.0).round() as u32;
    n.div_ceil(10_000) as u8
}
