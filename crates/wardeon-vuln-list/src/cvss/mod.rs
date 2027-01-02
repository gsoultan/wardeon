// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! How bad a vulnerability is, worked out from what is said of it.
//!
//! What is published has the vector, such as
//! `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`, and not the number that
//! people know it by. Only the base metrics count: the others are for who has
//! the system.

mod v3;
mod v4;

/// The base score of `vector` in tenths, if it is one of CVSS 3 or 4.
pub fn score(vector: &str) -> Option<u8> {
    let (version, metrics) = vector.trim().strip_prefix("CVSS:")?.split_once('/')?;
    let metrics = Metrics(metrics);
    match version {
        // They differ in how the last digit is rounded, and that hardly ever.
        "3.0" | "3.1" => v3::score(&metrics),
        "4.0" => v4::score(&metrics),
        _ => None,
    }
}

/// The metrics of a vector.
struct Metrics<'a>(&'a str);

impl Metrics<'_> {
    /// Which of `values`, one letter each, the metric `name` has.
    fn of(&self, name: &str, values: &str) -> Option<usize> {
        let mut all = self.0.split('/').filter_map(|m| m.split_once(':'));
        let (_, value) = all.find(|(n, _)| *n == name)?;
        let mut letters = value.chars();
        let letter = letters.next()?;
        letters.next().is_none().then(|| values.find(letter))?
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Scores that another implementation gave, ae-cvss-calculator 1.0.13:
    /// vectors as they are published, and others that cover what there is.
    #[test]
    fn it_gives_what_others_give() {
        let (mut wrong, mut n) = (Vec::new(), 0);
        for line in include_str!("../../tests/cvss.txt").lines() {
            let (want, vector) = line.split_once(' ').unwrap();
            let got = score(vector).map_or("none".into(), |s| s.to_string());
            n += 1;
            if got != want {
                wrong.push(format!("{vector} is {want} and not {got}"));
            }
        }
        assert!(
            n > 500 && wrong.is_empty(),
            "{} of {n}: {wrong:#?}",
            wrong.len()
        );
    }

    #[test]
    fn what_is_no_whole_vector_has_no_score() {
        let whole = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
        assert_eq!(score(whole), Some(98));
        assert_eq!(score(&format!("{whole}/E:P/RL:O")), Some(98));
        for odd in [
            "",
            "AV:N/AC:L/Au:N/C:P/I:P/A:P",
            "CVSS:3.1",
            "CVSS:3.1/",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
            "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:NN/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:5.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:4.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ] {
            assert_eq!(score(odd), None, "{odd}");
        }
    }
}
