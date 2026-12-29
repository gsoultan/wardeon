// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! When the next message may go.
//!
//! The first alert after a quiet time is told at once. While more keep
//! coming the time between two messages doubles, up to [`MOST`], and each
//! message tells of all that came since the one before: an attack that goes
//! on for a day is some hundred messages, not ten thousand. An alert that is
//! worse than any told since it began does not wait for that.

use std::time::{Duration, Instant};

/// The least and the most time between two messages to a person.
const LEAST: Duration = Duration::from_secs(10);
const MOST: Duration = Duration::from_secs(600);
/// How long to wait for what follows on the first alert, so that both are
/// one message.
const SETTLE: Duration = Duration::from_secs(2);
/// Between two turns to a program, which reads each alert by itself.
const PROGRAM: Duration = Duration::from_secs(1);
/// How long it has to be quiet until the next alert is a first one again,
/// on top of the time it would have waited anyway.
const CALM: Duration = Duration::from_secs(600);

/// How long to wait after a failure, which doubles up to the second.
const RETRY: Duration = Duration::from_secs(30);
const RETRY_MOST: Duration = Duration::from_secs(900);
/// The longest wait a server may ask for.
const ASKED_MOST: Duration = Duration::from_secs(3600);

/// The pace of one channel.
#[derive(Clone, Copy, Debug)]
pub struct Pace {
    /// For a program: no waiting for more, and always the same gap.
    program: bool,
    gap: Duration,
    sent: Option<Instant>,
    /// The most severe that was told since it was quiet, as a number.
    worst: i32,
    /// How often in a row it failed, and until when to wait since.
    pub failures: u32,
    retry: Option<Instant>,
}

impl Pace {
    /// One that has sent nothing yet.
    pub fn new(program: bool) -> Pace {
        Pace {
            program,
            gap: if program { PROGRAM } else { LEAST },
            sent: None,
            worst: 0,
            failures: 0,
            retry: None,
        }
    }

    /// When to send what has waited since `since` and is at most this
    /// severe.
    pub fn next(&self, since: Instant, severity: i32) -> Instant {
        if let Some(at) = self.retry {
            return at;
        }
        let settled = if self.program { since } else { since + SETTLE };
        let Some(sent) = self.sent else {
            return settled;
        };
        let gap = if severity > self.worst && !self.program {
            LEAST
        } else {
            self.gap
        };
        settled.max(sent + gap)
    }

    /// A message went at `now`, about alerts at most this severe.
    pub fn sent(&mut self, now: Instant, severity: i32) {
        (self.failures, self.retry) = (0, None);
        let before = self.sent.replace(now);
        if self.program {
            return;
        }
        let quiet = before.is_none_or(|b| now.saturating_duration_since(b) >= self.gap + CALM);
        if quiet {
            (self.gap, self.worst) = (LEAST, severity);
        } else {
            self.gap = (self.gap * 2).min(MOST);
            self.worst = self.worst.max(severity);
        }
    }

    /// One did not go at `now`; `asked` is how long the server wants to be
    /// left alone. Gives how long to wait.
    pub fn failed(&mut self, now: Instant, asked: Option<Duration>) -> Duration {
        let doubled = RETRY * 2_u32.pow(self.failures.min(8));
        self.failures = self.failures.saturating_add(1);
        let wait = doubled.min(RETRY_MOST);
        let wait = asked.map_or(wait, |a| a.min(ASKED_MOST).max(wait.min(LEAST)));
        self.retry = Some(now + wait);
        wait
    }

    /// Waits for no failure any more.
    pub fn retry_now(&mut self) {
        self.retry = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    /// The seconds at which messages go out when alerts of `severity(t)`
    /// come every second for `n` seconds.
    fn sent(program: bool, n: u32, severity: impl Fn(u32) -> i32) -> Vec<u32> {
        let (mut p, start) = (Pace::new(program), Instant::now());
        let (mut out, mut waiting) = (Vec::new(), None::<(Instant, i32)>);
        for t in 0..n {
            let now = start + S * t;
            let s = severity(t);
            if s > 0 {
                let (since, worst) = waiting.unwrap_or((now, 0));
                waiting = Some((since, worst.max(s)));
            }
            if let Some((since, worst)) = waiting
                && p.next(since, worst) <= now
            {
                p.sent(now, worst);
                waiting = None;
                out.push(t);
            }
        }
        out
    }

    #[test]
    fn a_flood_is_told_at_once_and_then_ever_less_often() {
        let day = sent(false, 86_400, |_| 3);
        assert_eq!(
            day.get(..9),
            Some([2, 12, 32, 72, 152, 312, 632, 1232, 1832].as_slice())
        );
        assert!((140..160).contains(&day.len()), "{}", day.len());
        assert_eq!(day.last().map(|d| d % 600), Some(32));
    }

    #[test]
    fn the_next_alert_after_a_quiet_time_is_told_at_once() {
        let at = |t| i32::from(t < 700 || t == 1900);
        let all = sent(false, 3000, at);
        // What came last is told, if late.
        assert_eq!(all, [2, 12, 32, 72, 152, 312, 632, 1232, 1902]);
        // Half as long is no quiet time.
        let all = sent(false, 3000, |t| i32::from(t == 0 || t == 400 || t == 403));
        assert_eq!(all, [2, 402, 422]);
    }

    #[test]
    fn something_worse_does_not_wait_and_the_same_again_does() {
        let at = |t| match t {
            1300 | 1330 => 5,
            1400 => 4,
            _ => 3,
        };
        let all = sent(false, 2500, at);
        let late: Vec<_> = all.into_iter().filter(|t| *t > 1000).collect();
        assert_eq!(late, [1232, 1300, 1900]);
        // But never less than ten seconds after the one before.
        let all = sent(false, 30, |t| if t == 4 { 5 } else { i32::from(t == 0) });
        assert_eq!(all, [2, 12]);
    }

    #[test]
    fn a_program_gets_everything_every_second() {
        assert_eq!(sent(true, 5, |_| 1), [0, 1, 2, 3, 4]);
    }

    #[test]
    fn a_failure_is_waited_out_longer_each_time_and_a_server_is_heeded() {
        let (mut p, now) = (Pace::new(false), Instant::now());
        let waits: Vec<_> = (0..8).map(|_| p.failed(now, None).as_secs()).collect();
        assert_eq!(waits, [30, 60, 120, 240, 480, 900, 900, 900]);
        assert!(p.retry.is_some() && p.failures == 8);
        // Not even something worse goes sooner.
        assert_eq!(p.next(now, 5), now + S * 900);
        assert_eq!(p.failed(now, Some(S * 42)), S * 42);
        assert_eq!(p.next(now, 5), now + S * 42);
        assert_eq!(p.failed(now, Some(S * 9999)), S * 3600);
        assert_eq!(p.failed(now, Some(Duration::ZERO)), S * 10);
        p.retry_now();
        assert!(p.retry.is_none() && p.failures > 8);
        assert_eq!(p.next(now, 1), now + SETTLE);
        p.sent(now, 1);
        assert_eq!((p.failures, p.retry), (0, None));
        assert_eq!(p.failed(now, None), S * 30);
        for _ in 0..100 {
            assert!(p.failed(now, None) <= S * 900);
        }
    }
}
