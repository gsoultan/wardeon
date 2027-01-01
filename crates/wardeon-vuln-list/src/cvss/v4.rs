// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! CVSS 4.0: <https://www.first.org/cvss/v4.0/specification-document>,
//! section 8.
//!
//! Vectors that are about as bad are in one of 270 classes, and experts gave
//! each class a score, which is that of the worst in it. One that is less bad
//! than the worst has less, in proportion to how far it is on the way to the
//! class below.

use super::Metrics;

/// The score of each class in tenths. A class is five numbers, 0 the worst:
/// what it takes to reach it (0 to 2), how hard it is (0 to 1), what is lost
/// and how much that is missed (5 pairs), what is lost elsewhere (0 to 2) and
/// whether somebody uses it (0 to 2). The first three choose the line.
const SCORES: [[u8; 9]; 30] = [
    [100, 98, 95, 100, 93, 91, 93, 89, 81],
    [99, 95, 92, 96, 87, 81, 90, 80, 68],
    [98, 95, 90, 93, 89, 81, 88, 78, 69],
    [95, 92, 84, 92, 81, 65, 80, 70, 48],
    [92, 82, 72, 79, 69, 50, 69, 55, 27],
    [99, 95, 92, 95, 90, 84, 92, 82, 72],
    [97, 92, 85, 91, 83, 71, 81, 71, 53],
    [95, 92, 85, 92, 80, 70, 84, 71, 50],
    [93, 85, 73, 82, 72, 59, 70, 52, 30],
    [86, 75, 52, 71, 52, 29, 63, 29, 17],
    [98, 94, 91, 94, 86, 77, 87, 74, 63],
    [95, 87, 81, 89, 74, 64, 75, 63, 49],
    [94, 88, 76, 86, 74, 59, 72, 57, 52],
    [89, 77, 67, 76, 58, 50, 57, 52, 25],
    [83, 70, 54, 65, 58, 26, 53, 21, 13],
    [95, 88, 76, 90, 75, 61, 77, 68, 52],
    [90, 76, 70, 77, 62, 53, 66, 59, 30],
    [89, 76, 62, 74, 57, 47, 61, 57, 24],
    [78, 67, 58, 59, 57, 23, 52, 29, 16],
    [71, 59, 30, 58, 26, 15, 23, 13, 6],
    [93, 86, 75, 86, 74, 56, 70, 52, 40],
    [87, 72, 58, 74, 61, 34, 54, 40, 22],
    [85, 74, 62, 72, 55, 46, 53, 34, 19],
    [75, 55, 51, 57, 41, 19, 36, 19, 8],
    [64, 51, 20, 47, 21, 11, 24, 9, 4],
    [88, 73, 60, 73, 59, 41, 54, 45, 20],
    [75, 53, 50, 55, 40, 20, 43, 22, 11],
    [75, 58, 40, 61, 48, 20, 46, 17, 8],
    [55, 45, 21, 51, 18, 9, 18, 7, 2],
    [53, 24, 14, 24, 12, 5, 10, 3, 1],
];

/// What is lost and how much that is missed, as pairs in the order of
/// [`SCORES`].
const LOSSES: [(u8, u8); 5] = [(0, 0), (0, 1), (1, 0), (1, 1), (2, 1)];

fn class(reach: usize, hard: usize, loss: usize, beyond: usize) -> Option<f64> {
    if reach > 2 || hard > 1 || loss > 4 || beyond > 2 {
        return None;
    }
    // Whether somebody uses it is not part of the base score, which takes
    // the worst.
    let line = SCORES.get((reach * 2 + hard) * 5 + loss)?;
    line.get(beyond * 3).map(|s| f64::from(*s))
}

pub fn score(m: &Metrics<'_>) -> Option<u8> {
    let (av, pr, ui) = (m.of("AV", "NALP")?, m.of("PR", "NLH")?, m.of("UI", "NPA")?);
    let (ac, at) = (m.of("AC", "LH")?, m.of("AT", "NP")?);
    let here = [m.of("VC", "HLN")?, m.of("VI", "HLN")?, m.of("VA", "HLN")?];
    let there = [m.of("SC", "HLN")?, m.of("SI", "HLN")?, m.of("SA", "HLN")?];
    if here == [2; 3] && there == [2; 3] {
        return Some(0);
    }
    let [vc, vi, va] = here;

    let reach = match (av, pr, ui) {
        (0, 0, 0) => 0,
        (3, _, _) => 2,
        _ if av == 0 || pr == 0 || ui == 0 => 1,
        _ => 2,
    };
    let hard = usize::from((ac, at) != (0, 0));
    let loss = match (vc, vi, va) {
        (0, 0, _) => (0, 0),
        _ if here.contains(&0) => (1, 0),
        _ => (2, 1),
    };
    let beyond = if there.contains(&0) { 1 } else { 2 };
    let at_loss = |l: (u8, u8)| LOSSES.iter().position(|x| *x == l);
    let row = at_loss(loss)?;
    let score = class(reach, hard, row, beyond)?;

    // How far it is from the worst of its class, in steps, and how many steps
    // the class has, for each of the numbers.
    let worst = |of: &[&[usize]], is: &[usize]| {
        let steps = |w: &&[usize]| -> Option<usize> {
            let each = is.iter().zip(w.iter()).map(|(i, w)| i.checked_sub(*w));
            each.sum()
        };
        of.iter().find_map(steps)
    };
    let reached = match reach {
        0 => worst(&[&[0, 0, 0]], &[av, pr, ui]),
        1 => worst(&[&[1, 0, 0], &[0, 1, 0], &[0, 0, 1]], &[av, pr, ui]),
        _ => worst(&[&[3, 0, 0], &[1, 1, 1]], &[av, pr, ui]),
    }?;
    let hardness = match hard {
        0 => worst(&[&[0, 0]], &[ac, at]),
        _ => worst(&[&[1, 0], &[0, 1]], &[ac, at]),
    }?;
    let lost = match loss {
        (0, _) => worst(&[&[0, 0, 0]], &here),
        (1, _) => worst(&[&[1, 0, 0], &[0, 1, 0]], &here),
        _ => worst(&[&[1, 1, 1]], &here),
    }?;
    let lost_there = match beyond {
        1 => worst(&[&[0, 0, 0]], &there),
        _ => worst(&[&[1, 1, 1]], &there),
    }?;

    let below_loss = match loss {
        // Two are below this one, and the higher counts.
        (0, _) => [Some((0, 1)), Some((1, 0))],
        (1, _) => [Some((1, 1)), None],
        _ => [None, None],
    };
    let below_loss = below_loss
        .into_iter()
        .filter_map(|l| class(reach, hard, at_loss(l?)?, beyond))
        .reduce(f64::max);
    let steps = |n: &[usize], at: usize| n.get(at).copied();
    let numbers = [
        (
            class(reach + 1, hard, row, beyond),
            reached,
            steps(&[1, 4, 5], reach)?,
        ),
        (
            class(reach, hard + 1, row, beyond),
            hardness,
            steps(&[1, 2], hard)?,
        ),
        (below_loss, lost, steps(&[7, 6, 8, 8, 10], row)?),
        (
            class(reach, hard, row, beyond + 1),
            lost_there,
            steps(&[6, 5, 4], beyond)?,
        ),
        // Whether somebody uses it always has a class below, and the worst
        // of it is taken.
        (Some(score), 0, 1),
    ];
    let (mut less, mut n) = (0.0, 0.0);
    for (below, far, of) in numbers {
        if let Some(below) = below {
            less += (score - below) * far as f64 / of as f64;
            n += 1.0;
        }
    }
    // What a processor makes of 8.25 may be a little less, and is 8.3.
    Some((score - less / n + 1e-7).round().clamp(0.0, 100.0) as u8)
}
