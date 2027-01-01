// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! What the maker of a machine wrote down about it, as the standard for that
//! (SMBIOS) has it: a list of things, of which one is the machine.

/// What comes before the list: how Windows got it, and how long it is.
const HEAD: usize = 8;
/// The number of the thing that is the machine.
const MACHINE: u8 = 1;
/// And of the one after the last.
const END: u8 = 127;

/// Who made it, what they call it, and its number.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Machine {
    pub vendor: String,
    pub model: String,
    pub serial: String,
}

/// The machine in `table`, if it is there.
pub fn machine(table: &[u8]) -> Option<Machine> {
    let mut rest = table.get(HEAD..)?;
    // Each has two bytes of its own at least, and two zeros.
    while let &[kind, len, ..] = rest {
        let (head, texts) = rest.split_at_checked(len.into())?;
        // After the last text is another zero. Without any, there are two.
        let end = texts.windows(2).position(|w| w == [0, 0])?;
        let (texts, after) = texts.split_at_checked(end)?;
        if kind == MACHINE {
            let text = |at: usize| {
                // Which of them, from 1. 0 is none.
                let which = usize::from(*head.get(at)?).checked_sub(1)?;
                let text = texts.split(|b| *b == 0).nth(which)?;
                Some(String::from_utf8_lossy(text).trim().to_owned())
            };
            let text = |at| text(at).unwrap_or_default();
            return Some(Machine {
                vendor: text(4),
                model: text(5),
                serial: text(7),
            });
        }
        if kind == END {
            break;
        }
        rest = after.get(2..)?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A table with `things`, each with its kind, what follows, and texts.
    fn table(things: &[(u8, &[u8], &[&str])]) -> Vec<u8> {
        let mut all = vec![0; HEAD];
        for (kind, body, texts) in things {
            let len = u8::try_from(4 + body.len()).unwrap_or(0);
            all.extend([*kind, len, 0, 0]);
            all.extend(*body);
            for t in *texts {
                all.extend(t.as_bytes());
                all.push(0);
            }
            if texts.is_empty() {
                all.push(0);
            }
            all.push(0);
        }
        all
    }

    #[test]
    fn a_machine_is_found_among_other_things() {
        let of = |vendor: &str, model: &str, serial: &str| Machine {
            vendor: vendor.into(),
            model: model.into(),
            serial: serial.into(),
        };
        let bios: (u8, &[u8], &[&str]) = (0, &[1, 2], &["ACME BIOS", "1.0"]);
        let empty: (u8, &[u8], &[&str]) = (11, &[], &[]);
        let texts = &["ACME ", "Rocket", "v1", "42-A"];
        let all = table(&[bios, empty, (1, &[1, 2, 3, 4, 9], texts), (127, &[], &[])]);
        assert_eq!(machine(&all), Some(of("ACME", "Rocket", "42-A")));
        // Cut anywhere, it is no machine or the same one.
        for end in 0..all.len() {
            let found = machine(all.get(..end).unwrap_or_default());
            assert!(found.is_none_or(|m| m == of("ACME", "Rocket", "42-A")));
        }
        let none = table(&[bios, (1, &[0, 7], &["ACME"]), (127, &[], &[])]);
        assert_eq!(machine(&none), Some(Machine::default()));
        let after = table(&[(127, &[], &[]), (1, &[1, 1, 0, 1], &["x"])]);
        assert_eq!(machine(&after), None);
        // One that says it is longer than all there is, or has no length.
        assert_eq!(machine(&[0, 0, 0, 0, 0, 0, 0, 0, 1, 255, 0, 0]), None);
        assert_eq!(machine(&[0; 64]), None);
    }
}
