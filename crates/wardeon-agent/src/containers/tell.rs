// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Says what Docker told, in a line that the hub can read.
//!
//! Docker tells everything, and most of it each time: a container that is
//! started makes five events. What is said here is what somebody did or what
//! went wrong.

use std::collections::VecDeque;
use std::fmt::Write as _;

use wardeon_core::ecs;
use wardeon_core::json::{self, Spare, Value};

use super::about::{About, MAX_LIST_BYTES, mark};

/// How many containers are remembered, which is for their health checks. One
/// that was forgotten is asked about again.
const MAX_KNOWN: usize = 1024;

/// The most bytes of a command that are told, and of anything else.
const MAX_COMMAND_BYTES: usize = 4096;
const MAX_TEXT_BYTES: usize = 512;
/// How much of a command is in the sentence.
const MAX_SAID_BYTES: usize = 200;

/// Who knows more of a container.
pub trait Ask {
    /// The answer to `GET what`, if there is one.
    fn ask(&self, what: &str) -> Option<String>;
}

/// `text` up to `most` bytes.
pub fn cut(text: &str, most: usize) -> &str {
    if text.len() <= most {
        return text;
    }
    let end = (0..=most).rev().find(|i| text.is_char_boundary(*i));
    text.get(..end.unwrap_or(0)).unwrap_or("")
}

/// Turns Docker's events into lines. Allocates nothing once it has seen its
/// longest event, but for what is asked of a container.
#[derive(Debug, Default)]
pub struct Teller {
    heard: Heard,
    spare: Spare,
    line: Line,
    known: Memory,
}

/// What an event says.
#[derive(Debug, Default)]
struct Heard {
    kind: String,
    action: String,
    id: String,
    name: String,
    image: String,
    exit_code: String,
    old_name: String,
    new_image: String,
    nanos: i64,
}

/// What is known of a container.
#[derive(Debug)]
struct Known {
    id: String,
    health: Option<u64>,
    /// What it was like when it was made, for one that is gone again as soon
    /// as it begins.
    made: Option<About>,
}

impl Heard {
    fn read(&mut self, event: &str, spare: &mut Spare) -> bool {
        for s in [
            &mut self.kind,
            &mut self.action,
            &mut self.id,
            &mut self.name,
            &mut self.image,
            &mut self.exit_code,
            &mut self.old_name,
            &mut self.new_image,
        ] {
            s.clear();
        }
        self.nanos = 0;
        // Labels are among the attributes, but under none of these names:
        // Docker writes its own over them.
        let whole = json::object(event, false, spare, |name, value| {
            let text = match (name, value) {
                ("timeNano", Value::Number(n)) => {
                    self.nanos = n.parse().unwrap_or(0);
                    return;
                }
                (_, Value::Text(t)) => t,
                _ => return,
            };
            let to = match name {
                "Type" => &mut self.kind,
                "Action" => &mut self.action,
                "Actor.ID" => &mut self.id,
                "Actor.Attributes.name" => &mut self.name,
                "Actor.Attributes.image" => &mut self.image,
                "Actor.Attributes.exitCode" => &mut self.exit_code,
                "Actor.Attributes.oldName" => &mut self.old_name,
                "Actor.Attributes.imageRef" => &mut self.new_image,
                _ => return,
            };
            text.clone_into(to);
        });
        whole.is_ok() && !self.kind.is_empty()
    }
}

impl Teller {
    /// When the last event happened that was told, in nanoseconds since 1970.
    pub fn time(&self) -> i64 {
        self.heard.nanos
    }

    /// The line for `event`, with its end, if it is worth one and happened
    /// after `last`.
    pub fn tell(&mut self, event: &str, last: i64, docker: &impl Ask) -> Option<&str> {
        if !self.heard.read(event, &mut self.spare) {
            return self.unread();
        }
        if self.heard.nanos <= last {
            return None;
        }
        // `exec_start: sh -c id`, and one word for all others.
        let action = std::mem::take(&mut self.heard.action);
        let (word, rest) = action.split_once(": ").unwrap_or((&action, ""));
        let said = match self.heard.kind.as_str() {
            "container" => self.container(word, rest.trim_end(), docker),
            "image" => self.image(word),
            "plugin" => self.plugin(word),
            _ => false,
        };
        self.heard.action = action;
        said.then_some(self.line.0.as_str())
    }

    /// The line for an event that could not be read. Somebody may have made it
    /// so, with labels that are longer than anybody needs.
    pub fn unread(&mut self) -> Option<&str> {
        self.heard.nanos = 0;
        self.line.begin(format_args!(
            "Docker told something that is too long or cannot be read"
        ));
        self.line
            .add(ecs::EVENT_ACTION, "unreadable", MAX_TEXT_BYTES);
        self.line.end(self.heard.nanos);
        Some(&self.line.0)
    }

    /// Something happened to a container. Says whether that is in the line.
    fn container(&mut self, word: &str, rest: &str, docker: &impl Ask) -> bool {
        let mut about = None;
        let mut command = "";
        match word {
            "create" => {
                let made = About::of(&self.heard.id, docker);
                self.known.add(&self.heard.id, made);
                return false;
            }
            "start" => about = self.known.started(&self.heard.id, docker),
            "exec_start" if self.known.checks_health(&self.heard.id, rest, docker) => return false,
            "destroy" => self.known.0.retain(|k| k.id != self.heard.id),
            _ => {}
        }
        let shown = cut(&self.heard.name, MAX_TEXT_BYTES);
        let worth = match word {
            "start" => {
                self.line.begin(format_args!(
                    "Container {shown} was started from image {}{}",
                    cut(&self.heard.image, MAX_TEXT_BYTES),
                    about
                        .as_ref()
                        .map_or("; Docker did not say how it is set up", power),
                ));
                true
            }
            "exec_start" => {
                command = rest;
                let said = cut(rest, MAX_SAID_BYTES);
                let more = if said.len() < rest.len() { "..." } else { "" };
                self.line
                    .begin(format_args!("In container {shown} was run: {said}{more}"));
                true
            }
            "die" => {
                let code = cut(&self.heard.exit_code, MAX_TEXT_BYTES);
                self.line
                    .begin(format_args!("Container {shown} ended with code {code}"));
                true
            }
            "rename" => {
                let old = self.heard.old_name.trim_start_matches('/');
                let old = cut(old, MAX_TEXT_BYTES);
                self.line
                    .begin(format_args!("Container {old} is called {shown} now"));
                true
            }
            "commit" => {
                let image = cut(&self.heard.new_image, MAX_TEXT_BYTES);
                self.line
                    .begin(format_args!("Container {shown} was saved as image {image}"));
                true
            }
            "health_status" if rest == "unhealthy" => {
                self.line
                    .begin(format_args!("Container {shown} says that it is not well"));
                true
            }
            _ => match happened(word) {
                Some((before, after)) => {
                    self.line.begin(format_args!("{before} {shown}{after}"));
                    true
                }
                None => false,
            },
        };
        if worth {
            self.line.add(ecs::EVENT_ACTION, word, MAX_TEXT_BYTES);
            self.line
                .add(ecs::PROCESS_COMMAND_LINE, command, MAX_COMMAND_BYTES);
            self.line.detail(&self.heard, about.as_ref());
            self.line.end(self.heard.nanos);
        }
        worth
    }

    fn image(&mut self, word: &str) -> bool {
        let what = match word {
            "pull" => "was fetched",
            "push" => "was sent to a registry",
            "load" | "import" => "was made from a file",
            "save" => "was written to a file",
            "delete" => "was removed",
            _ => return false,
        };
        // `nginx:latest` where the name is `nginx`; or only a number.
        let shown = cut(&self.heard.id, MAX_TEXT_BYTES);
        self.line.begin(format_args!("Image {shown} {what}"));
        self.line.add(ecs::EVENT_ACTION, word, MAX_TEXT_BYTES);
        self.line.add(ecs::CONTAINER_IMAGE, shown, MAX_TEXT_BYTES);
        self.line.end(self.heard.nanos);
        true
    }

    fn plugin(&mut self, word: &str) -> bool {
        let what = match word {
            "install" => "was installed",
            "enable" => "was turned on",
            "disable" => "was turned off",
            "remove" => "was removed",
            _ => return false,
        };
        let shown = cut(&self.heard.name, MAX_TEXT_BYTES);
        self.line
            .begin(format_args!("Plugin {shown} of Docker {what}"));
        self.line.add(ecs::EVENT_ACTION, word, MAX_TEXT_BYTES);
        self.line.end(self.heard.nanos);
        true
    }
}

/// The containers that are known, the one that is known longest first.
#[derive(Debug, Default)]
struct Memory(VecDeque<Known>);

impl Memory {
    fn get(&mut self, id: &str) -> Option<&mut Known> {
        self.0.iter_mut().find(|k| k.id == id)
    }

    fn add(&mut self, id: &str, made: Option<About>) {
        if self.0.len() >= MAX_KNOWN {
            self.0.pop_front();
        }
        self.0.push_back(Known {
            id: id.to_owned(),
            health: made.as_ref().and_then(|a| a.health),
            made,
        });
    }

    /// Whether `command` is the one that looks whether the container is well.
    fn checks_health(&mut self, id: &str, command: &str, docker: &impl Ask) -> bool {
        if self.get(id).is_none() {
            self.add(id, About::of(id, docker));
        }
        let health = self.get(id).and_then(|k| k.health);
        health.is_some_and(|h| h == mark(command))
    }

    /// How the container is set up that begins.
    fn started(&mut self, id: &str, docker: &impl Ask) -> Option<About> {
        // It may be gone by now, and was there when it was made.
        let made = self.get(id).and_then(|k| k.made.take());
        let about = About::of(id, docker).or(made)?;
        if self.get(id).is_none() {
            self.add(id, None);
        }
        if let Some(k) = self.get(id) {
            k.health = about.health;
        }
        Some(about)
    }
}

/// The line that is written.
#[derive(Debug, Default)]
struct Line(String);

impl Line {
    /// Begins the line with a sentence.
    fn begin(&mut self, sentence: std::fmt::Arguments<'_>) {
        self.0.clear();
        self.0.push_str(r#"{"message":""#);
        let _ = Quoted(&mut self.0, 2 * MAX_TEXT_BYTES).write_fmt(sentence);
        self.0.push('"');
    }

    /// Adds a member, if there is anything in it.
    fn add(&mut self, name: &str, value: &str, most: usize) {
        if value.is_empty() {
            return;
        }
        let _ = write!(self.0, r#","{name}":""#);
        let _ = Quoted(&mut self.0, most).write_str(value);
        self.0.push('"');
    }

    /// Adds what is known of the container.
    fn detail(&mut self, heard: &Heard, about: Option<&About>) {
        self.add(ecs::CONTAINER_ID, &heard.id, MAX_TEXT_BYTES);
        self.add(ecs::CONTAINER_NAME, &heard.name, MAX_TEXT_BYTES);
        self.add(ecs::CONTAINER_IMAGE, &heard.image, MAX_TEXT_BYTES);
        self.add(ecs::PROCESS_EXIT_CODE, &heard.exit_code, MAX_TEXT_BYTES);
        self.add("docker.image.new", &heard.new_image, MAX_TEXT_BYTES);
        self.add(
            "docker.container.old_name",
            heard.old_name.trim_start_matches('/'),
            MAX_TEXT_BYTES,
        );
        let Some(a) = about else { return };
        if a.privileged {
            self.add(ecs::CONTAINER_PRIVILEGED, "true", MAX_TEXT_BYTES);
        }
        for (name, list) in [
            ("container.mounts", &a.mounts),
            ("container.host.namespaces", &a.shares),
            ("container.capabilities", &a.capabilities),
            ("container.devices", &a.devices),
            ("container.security_options", &a.security),
        ] {
            self.add(name, list, MAX_LIST_BYTES);
        }
    }

    /// Ends it, with when that was.
    fn end(&mut self, nanos: i64) {
        if nanos > 0 {
            let _ = write!(self.0, r#","@timestamp":{nanos}"#);
        }
        self.0.push_str("}\n");
    }
}

/// What is said of a container that can do more than others.
fn power(about: &About) -> &'static str {
    if about.privileged {
        ", with all the rights of this host"
    } else if !about.mounts.is_empty() {
        ", with files of this host"
    } else {
        ""
    }
}

/// What happened, before and after the container's name.
fn happened(word: &str) -> Option<(&'static str, &'static str)> {
    Some(match word {
        "oom" => ("Container", " had no memory left"),
        "archive-path" => ("Files were copied out of container", ""),
        "extract-to-dir" => ("Files were copied into container", ""),
        "export" => ("All files were copied out of container", ""),
        "update" => ("The limits of container", " were changed"),
        "checkpoint" => ("The memory of container", " was written to a file"),
        "destroy" => ("Container", " was removed"),
        _ => return None,
    })
}

/// Writes text as it is between quotes in JSON, up to so many bytes. What is
/// escaped is longer, and a line has to fit in what the agent reads as one.
struct Quoted<'a>(&'a mut String, usize);

impl std::fmt::Write for Quoted<'_> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        for c in s.chars() {
            let long = match c {
                '"' | '\\' => 2,
                c if c.is_control() => 6,
                c => c.len_utf8(),
            };
            let Some(left) = self.1.checked_sub(long) else {
                self.1 = 0;
                break;
            };
            self.1 = left;
            match c {
                '"' | '\\' => {
                    self.0.push('\\');
                    self.0.push(c);
                }
                // The journal keeps a line as it is, and so does this.
                c if c.is_control() => write!(self.0, "\\u{:04x}", u32::from(c))?,
                c => self.0.push(c),
            }
        }
        Ok(())
    }
}
