// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Matches every rule against an event in one pass.
//!
//! Trying each rule in turn would make the thousandth rule cost as much as
//! the first. Instead every text a rule looks for becomes an *atom*, shared
//! by the rules that use it, and each field is read once: a three-byte
//! window slides over the value, and only where it meets a window some atom
//! holds is that atom compared. An atom that is found wakes the rules that
//! need it; a rule none of whose needed atoms is found is never looked at.
//! What cannot be found this way (regular expressions, networks, numbers)
//! is worked out only for a rule that is already awake, and once per event.
//!
//! [`Engine`] never changes after [`Engine::new`] and is shared by every
//! worker; what changes per event lives in a [`Scratch`] each worker keeps,
//! so matching takes no lock and, once warm, allocates nothing.

use std::collections::HashMap;
use std::net::IpAddr;

use kinex::{Cache, Fuel, Regex, RegexBuilder};
use wardeon_core::Event;

use crate::pattern::{Pattern, Shape};
use crate::sigma::{Check, Expr, Field, Order};

/// The steps one regular expression may take over one value. Linear-time
/// matching needs a few per byte, so only a very large pattern on a very
/// long value runs out; that counts as no match and is counted.
const REGEX_FUEL: u64 = 1 << 20;
/// Memory for the regular expressions' caches, per worker.
const REGEX_CACHE_BYTES: usize = 16 * 1024 * 1024;
/// The most bytes of a value shown in an explanation.
const SHOWN_BYTES: usize = 512;

/// Field ids of the parts every event has.
const ANY: u16 = 0;
const MESSAGE: u16 = 1;
const SOURCE: u16 = 2;
const SEVERITY: u16 = 3;
/// A field no rule reads.
const UNKNOWN: u16 = u16::MAX;

/// Every rule, compiled.
#[derive(Default)]
pub struct Engine {
    names: Names,
    fields: Vec<FieldSet>,
    atoms: Vec<Atom>,
    nodes: Vec<Node>,
    /// The children of `And` and `Or` nodes, back to back.
    kids: Vec<u32>,
    /// Each rule's top node.
    roots: Vec<u32>,
    /// Rules nothing can wake, looked at for every event.
    always: Vec<u32>,
}

struct Atom {
    field: u16,
    test: Test,
    /// Rules this wakes when it is found.
    wakes: Vec<u32>,
}

enum Test {
    Text(Pattern),
    Regex(Box<Regex>, usize),
    Net(u128, u128),
    Compare(Order, f64),
    Exists,
}

impl Test {
    /// Whether the pass over the field settles it, rather than a rule
    /// asking.
    fn is_scanned(&self) -> bool {
        matches!(self, Test::Text(_))
    }
}

#[derive(Clone, Copy)]
enum Node {
    And(u32, u32),
    Or(u32, u32),
    Not(u32),
    Atom(u32),
}

/// What to look for in one field.
#[derive(Default)]
struct FieldSet {
    /// Whole values, by [`whole_key`], sorted.
    whole: Vec<(u64, u32)>,
    /// Texts too short to have a window, compared one by one.
    short: Vec<u32>,
    /// The other texts, those looked for in every field among them.
    windows: Windows,
    /// Rules the field's presence wakes.
    wakes: Vec<u32>,
}

/// Where the match is worth looking for.
enum Wake {
    /// Nothing: the rule can match an event that has none of its texts.
    Always,
    /// When one of these is found, and how often that is likely to be.
    On(Vec<Need>, u32),
}

#[derive(Clone, Copy, PartialEq)]
enum Need {
    Atom(u32),
    Field(u16),
}

/// One worker's working memory for [`Engine::run`]. Its size follows the
/// rules, not the events.
#[derive(Default)]
pub struct Scratch {
    /// Marks everything below as belonging to this event, so starting an
    /// event is one addition rather than clearing it all.
    turn: u32,
    /// Per atom: `turn * 2 + 1` if it holds, `turn * 2` if it does not.
    atoms: Vec<u32>,
    /// Per atom: the value it was last tried on.
    tried: Vec<u32>,
    value: u32,
    present: Vec<u32>,
    awake: Vec<u32>,
    queue: Vec<u32>,
    /// The field id of each of the event's fields.
    ids: Vec<u16>,
    hits: Vec<u32>,
    caches: Vec<Cache>,
    out_of_fuel: u64,
}

/// A field's value that made a rule match, and what the rule asked of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Matched {
    /// The field.
    pub field: String,
    /// Its value, cut if long.
    pub value: String,
    /// What the rule asked, such as `contains "failed password"`.
    pub test: String,
}

impl Engine {
    /// Compiles `rules`; each keeps its place as its number in
    /// [`Engine::run`]'s result.
    ///
    /// # Errors
    /// If a regular expression or an address cannot be used. Rules read by
    /// [`crate::sigma::parse`] have been checked, so this is for others.
    pub fn new<'r>(rules: impl IntoIterator<Item = &'r Expr>) -> Result<Engine, String> {
        let mut b = Builder {
            engine: Engine::default(),
            ids: HashMap::new(),
            known: HashMap::new(),
            regexes: Vec::new(),
        };
        b.engine.fields.resize_with(4, FieldSet::default);
        for e in rules {
            b.rule(e)?;
        }
        b.finish()
    }

    /// How many rules no text can wake, so they are looked at for every
    /// event.
    pub fn always_count(&self) -> usize {
        self.always.len()
    }

    /// Whether rule `r` is looked at for every event.
    pub fn is_always(&self, r: u32) -> bool {
        self.always.contains(&r)
    }

    /// The rules `e` matches, by number.
    pub fn run<'s>(&self, e: &Event, s: &'s mut Scratch) -> &'s [u32] {
        s.start(self);
        self.look(MESSAGE, e.message(), s);
        self.look(SOURCE, e.source(), s);
        self.look(SEVERITY, e.severity().as_str(), s);
        for i in 0..e.field_count() {
            let Some((name, value)) = e.field_at(i) else {
                break;
            };
            let id = self.names.find(name);
            s.ids.push(id);
            self.look(id, value, s);
        }
        for &r in &self.always {
            s.wake(r);
        }
        let mut at = 0;
        while let Some(&r) = s.queue.get(at) {
            at += 1;
            if let Some(&root) = self.roots.get(r as usize)
                && self.eval(root, e, s)
            {
                s.hits.push(r);
            }
        }
        // Rules wake in the order their texts turn up in the event; report
        // them in their own.
        s.hits.sort_unstable();
        &s.hits
    }

    /// Reads one value of field `id`, settling every text test on it, those
    /// that look in every field among them.
    fn look(&self, id: u16, value: &str, s: &mut Scratch) {
        s.value = s.value.wrapping_add(1);
        self.whole(id, value, s);
        // Sigma's keywords look through the message and the fields, not
        // through who wrote the event or how loud it was.
        if !matches!(id, SOURCE | SEVERITY) {
            self.whole(ANY, value, s);
        }
        let own = if id == UNKNOWN { ANY } else { id };
        let Some(set) = self.fields.get(own as usize) else {
            return;
        };
        set.windows.scan(value.as_bytes(), |a, at| {
            if s.holds(a) {
                return;
            }
            let Some(p) = self.text(a) else { return };
            if p.shape() == Shape::Glob {
                // A glob is matched against the whole value, so once per
                // value however often its text turns up.
                match s.tried.get_mut(a as usize) {
                    Some(t) if *t != s.value => *t = s.value,
                    _ => return,
                }
            }
            if p.matches_at(value, at) {
                self.found(a, s);
            }
        });
    }

    /// The tests of field `id` that need the whole value.
    fn whole(&self, id: u16, value: &str, s: &mut Scratch) {
        let Some(set) = self.fields.get(id as usize) else {
            return;
        };
        if let Some(p) = s.present.get_mut(id as usize)
            && *p != s.turn
        {
            *p = s.turn;
            for &r in &set.wakes {
                s.wake(r);
            }
        }
        for &a in &set.short {
            if self.text(a).is_some_and(|p| p.matches(value)) {
                self.found(a, s);
            }
        }
        if !set.whole.is_empty() {
            let key = whole_key(value.as_bytes());
            let from = set.whole.partition_point(|(k, _)| *k < key);
            for &(_, a) in set.whole.iter().skip(from).take_while(|(k, _)| *k == key) {
                if self.text(a).is_some_and(|p| p.matches(value)) {
                    self.found(a, s);
                }
            }
        }
    }

    fn text(&self, a: u32) -> Option<&Pattern> {
        match self.atoms.get(a as usize).map(|a| &a.test) {
            Some(Test::Text(p)) => Some(p),
            _ => None,
        }
    }

    fn found(&self, a: u32, s: &mut Scratch) {
        if s.holds(a) {
            return;
        }
        s.settle(a, true);
        if let Some(atom) = self.atoms.get(a as usize) {
            for &r in &atom.wakes {
                s.wake(r);
            }
        }
    }

    /// Whether node `n` holds. Conditions are at most
    /// `sigma::MAX_DEPTH` deep, so this recursion is bounded.
    fn eval(&self, n: u32, e: &Event, s: &mut Scratch) -> bool {
        match self.nodes.get(n as usize) {
            Some(&Node::And(from, to)) => {
                self.children(from, to).iter().all(|&k| self.eval(k, e, s))
            }
            Some(&Node::Or(from, to)) => {
                self.children(from, to).iter().any(|&k| self.eval(k, e, s))
            }
            Some(&Node::Not(k)) => !self.eval(k, e, s),
            Some(&Node::Atom(a)) => self.atom(a, e, s),
            None => false,
        }
    }

    fn children(&self, from: u32, to: u32) -> &[u32] {
        self.kids.get(from as usize..to as usize).unwrap_or(&[])
    }

    fn atom(&self, a: u32, e: &Event, s: &mut Scratch) -> bool {
        if let Some(&v) = s.atoms.get(a as usize)
            && v >> 1 == s.turn
        {
            return v & 1 == 1;
        }
        let Some(atom) = self.atoms.get(a as usize) else {
            return false;
        };
        let holds = match &atom.test {
            // The pass over the event would have found it.
            Test::Text(_) => false,
            Test::Exists => s.present.get(atom.field as usize) == Some(&s.turn),
            Test::Regex(re, slot) => {
                let Scratch {
                    caches,
                    ids,
                    out_of_fuel,
                    ..
                } = s;
                let Some(cache) = caches.get_mut(*slot) else {
                    return false;
                };
                values(atom.field, ids, e).any(|v| {
                    let mut fuel = Fuel::new(REGEX_FUEL);
                    re.is_match_with(cache, v.as_bytes(), &mut fuel)
                        .unwrap_or_else(|_| {
                            *out_of_fuel += 1;
                            false
                        })
                })
            }
            Test::Net(net, mask) => values(atom.field, &s.ids, e)
                .filter_map(|v| v.parse::<IpAddr>().ok())
                .any(|a| address(a) & mask == *net),
            Test::Compare(o, want) => values(atom.field, &s.ids, e)
                .filter_map(|v| v.trim().parse::<f64>().ok())
                .any(|v| compare(*o, v, *want)),
        };
        s.settle(a, holds);
        holds
    }

    /// The values that made rule `r` match `e`, right after
    /// [`Engine::run`] on the same event and scratch.
    pub fn explain(&self, r: u32, e: &Event, s: &mut Scratch) -> Vec<Matched> {
        let mut atoms = Vec::new();
        if let Some(&root) = self.roots.get(r as usize) {
            self.reasons(root, e, s, &mut atoms);
        }
        let mut out: Vec<Matched> = Vec::new();
        for a in atoms {
            let Some(atom) = self.atoms.get(a as usize) else {
                continue;
            };
            for (name, value) in named_values(atom.field, &s.ids, e) {
                let text = match &atom.test {
                    Test::Text(p) if p.matches(value) => format!("{p}"),
                    Test::Text(_) => continue,
                    Test::Regex(re, slot) => {
                        let hit = s.caches.get_mut(*slot).is_some_and(|c| {
                            re.is_match_with(c, value.as_bytes(), &mut Fuel::new(REGEX_FUEL))
                                .unwrap_or(false)
                        });
                        if !hit {
                            continue;
                        }
                        format!("matches /{}/", re.as_str())
                    }
                    Test::Net(..) => "is in the network the rule names".to_owned(),
                    Test::Compare(o, n) => format!("{}", Check::Compare(*o, n.to_string())),
                    Test::Exists => "is present".to_owned(),
                };
                if !out.iter().any(|m| m.field == name && m.test == text) {
                    out.push(Matched {
                        field: name.to_owned(),
                        value: shown(value),
                        test: text,
                    });
                }
                break;
            }
        }
        out
    }

    /// Collects the atoms that hold and count towards node `n` holding.
    fn reasons(&self, n: u32, e: &Event, s: &mut Scratch, out: &mut Vec<u32>) {
        match self.nodes.get(n as usize) {
            Some(&(Node::And(from, to) | Node::Or(from, to))) => {
                for &k in self.children(from, to) {
                    if self.eval(k, e, s) {
                        self.reasons(k, e, s, out);
                    }
                }
            }
            Some(&Node::Atom(a)) if !out.contains(&a) => out.push(a),
            _ => {}
        }
    }
}

fn shown(value: &str) -> String {
    let mut end = value.len().min(SHOWN_BYTES);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value.get(..end).unwrap_or("").to_owned()
}

fn compare(o: Order, v: f64, want: f64) -> bool {
    match o {
        Order::Lt => v < want,
        Order::Le => v <= want,
        Order::Gt => v > want,
        Order::Ge => v >= want,
    }
}

/// An address as 128 bits, IPv4 as its IPv6-mapped form, so `10.0.0.1` and
/// `::ffff:10.0.0.1` are one address.
fn address(a: IpAddr) -> u128 {
    match a {
        IpAddr::V4(a) => a.to_ipv6_mapped().to_bits(),
        IpAddr::V6(a) => a.to_bits(),
    }
}

/// The values of field `id` in `e`.
fn values<'e>(id: u16, ids: &'e [u16], e: &'e Event) -> impl Iterator<Item = &'e str> {
    named_values(id, ids, e).map(|(_, v)| v)
}

/// The same, each with the name it goes by.
fn named_values<'e>(
    id: u16,
    ids: &'e [u16],
    e: &'e Event,
) -> impl Iterator<Item = (&'e str, &'e str)> {
    let own = match id {
        MESSAGE | ANY => Some(("message", e.message())),
        SOURCE => Some(("source", e.source())),
        SEVERITY => Some(("log.level", e.severity().as_str())),
        _ => None,
    };
    let fields = (0..e.field_count())
        .filter(move |&i| id == ANY || (id > SEVERITY && ids.get(i) == Some(&id)))
        .filter_map(|i| e.field_at(i));
    own.into_iter().chain(fields)
}

impl Scratch {
    /// Empty working memory; it takes its size from the first
    /// [`Engine::run`].
    pub fn new() -> Scratch {
        Scratch::default()
    }

    /// How many times a regular expression was given up on because a value
    /// was too much work for it.
    pub fn out_of_fuel(&self) -> u64 {
        self.out_of_fuel
    }

    /// Whether the last event matched rule `r`.
    pub fn matched(&self, r: u32) -> bool {
        self.hits.binary_search(&r).is_ok()
    }

    fn start(&mut self, engine: &Engine) {
        self.queue.clear();
        self.ids.clear();
        self.hits.clear();
        let regexes = engine.atoms.iter().filter_map(|a| match &a.test {
            Test::Regex(re, _) => Some(re),
            _ => None,
        });
        // `atoms` holds `turn * 2 + 1`, so turns run to 2^31 and then start
        // over from cleared marks.
        let fits = self.atoms.len() == engine.atoms.len()
            && self.awake.len() == engine.roots.len()
            && self.present.len() == engine.fields.len();
        if !fits || self.turn >= u32::MAX / 2 - 1 {
            for (v, n) in [
                (&mut self.atoms, engine.atoms.len()),
                (&mut self.tried, engine.atoms.len()),
                (&mut self.awake, engine.roots.len()),
                (&mut self.present, engine.fields.len()),
            ] {
                v.clear();
                v.resize(n, 0);
            }
            self.turn = 0;
            self.value = 0;
            if !fits || self.caches.is_empty() {
                self.caches = regexes.map(|re| re.create_cache()).collect();
            }
        }
        self.turn += 1;
        if self.value > u32::MAX / 2 {
            self.value = 0;
            self.tried.fill(0);
        }
    }

    fn holds(&self, a: u32) -> bool {
        self.atoms.get(a as usize) == Some(&(self.turn * 2 + 1))
    }

    fn settle(&mut self, a: u32, holds: bool) {
        if let Some(v) = self.atoms.get_mut(a as usize) {
            *v = self.turn * 2 + u32::from(holds);
        }
    }

    fn wake(&mut self, r: u32) {
        if let Some(w) = self.awake.get_mut(r as usize)
            && *w != self.turn
        {
            *w = self.turn;
            self.queue.push(r);
        }
    }
}

/// Turns rules into an [`Engine`].
struct Builder {
    engine: Engine,
    ids: HashMap<String, u16>,
    known: HashMap<(Field, Check), u32>,
    regexes: Vec<(u32, String)>,
}

impl Builder {
    fn rule(&mut self, e: &Expr) -> Result<(), String> {
        let r = number(self.engine.roots.len())?;
        let root = self.node(e)?;
        self.engine.roots.push(root);
        match self.wake(root) {
            Wake::Always => self.engine.always.push(r),
            Wake::On(needs, _) => {
                for n in needs {
                    let list = match n {
                        Need::Atom(a) => {
                            self.engine.atoms.get_mut(a as usize).map(|a| &mut a.wakes)
                        }
                        Need::Field(f) => {
                            self.engine.fields.get_mut(f as usize).map(|f| &mut f.wakes)
                        }
                    };
                    if let Some(list) = list
                        && !list.contains(&r)
                    {
                        list.push(r);
                    }
                }
            }
        }
        Ok(())
    }

    fn node(&mut self, e: &Expr) -> Result<u32, String> {
        let node = match e {
            Expr::And(v) | Expr::Or(v) => {
                let kids = v
                    .iter()
                    .map(|k| self.node(k))
                    .collect::<Result<Vec<_>, _>>()?;
                let from = number(self.engine.kids.len())?;
                self.engine.kids.extend(kids);
                let to = number(self.engine.kids.len())?;
                if matches!(e, Expr::And(_)) {
                    Node::And(from, to)
                } else {
                    Node::Or(from, to)
                }
            }
            Expr::Not(k) => Node::Not(self.node(k)?),
            Expr::Test(f, c) => Node::Atom(self.atom(f, c)?),
        };
        self.engine.nodes.push(node);
        number(self.engine.nodes.len() - 1)
    }

    fn field(&mut self, f: &Field) -> Result<u16, String> {
        let name = match f {
            Field::Any => return Ok(ANY),
            Field::Message => return Ok(MESSAGE),
            Field::Source => return Ok(SOURCE),
            Field::Severity => return Ok(SEVERITY),
            Field::Named(n) => n,
        };
        if let Some(&id) = self.ids.get(name) {
            return Ok(id);
        }
        let id = u16::try_from(self.engine.fields.len())
            .ok()
            .filter(|&id| id < UNKNOWN)
            .ok_or("the rules name too many fields")?;
        self.engine.fields.push(FieldSet::default());
        self.ids.insert(name.clone(), id);
        Ok(id)
    }

    fn atom(&mut self, f: &Field, c: &Check) -> Result<u32, String> {
        let key = (f.clone(), c.clone());
        if let Some(&a) = self.known.get(&key) {
            return Ok(a);
        }
        let field = self.field(f)?;
        let id = number(self.engine.atoms.len())?;
        let test = match c {
            Check::Text(p) => {
                if let Some(set) = self.engine.fields.get_mut(field as usize) {
                    let text = p.text().as_bytes();
                    if p.shape() == Shape::Equals {
                        set.whole.push((whole_key(text), id));
                    } else if let Some(at) = rarest(text) {
                        set.windows.add(text, at, id);
                    } else {
                        set.short.push(id);
                    }
                }
                Test::Text(p.clone())
            }
            Check::Regex(re) => {
                // Compiled at the end, when it is known how many share the
                // cache memory.
                self.regexes.push((id, re.clone()));
                Test::Exists
            }
            Check::Cidr(a, bits) => {
                let bits = u32::from(*bits) + if a.is_ipv4() { 96 } else { 0 };
                let mask = u128::MAX
                    .checked_shl(128u32.saturating_sub(bits))
                    .unwrap_or(0);
                Test::Net(address(*a) & mask, mask)
            }
            Check::Compare(o, n) => {
                Test::Compare(*o, n.parse().map_err(|_| format!("`{n}` is not a number"))?)
            }
            Check::Exists => Test::Exists,
        };
        self.engine.atoms.push(Atom {
            field,
            test,
            wakes: Vec::new(),
        });
        self.known.insert(key, id);
        Ok(id)
    }

    /// What must turn up in an event for node `n` to hold, choosing for an
    /// `and` whichever part turns up least.
    fn wake(&self, n: u32) -> Wake {
        match self.engine.nodes.get(n as usize) {
            Some(&Node::And(from, to)) => {
                let mut best: Option<(Vec<Need>, u32)> = None;
                for &k in self.engine.children(from, to) {
                    if let Wake::On(needs, often) = self.wake(k)
                        && best.as_ref().is_none_or(|(_, o)| often < *o)
                    {
                        best = Some((needs, often));
                    }
                }
                best.map_or(Wake::Always, |(n, o)| Wake::On(n, o))
            }
            Some(&Node::Or(from, to)) => {
                let (mut all, mut sum) = (Vec::new(), 0u32);
                for &k in self.engine.children(from, to) {
                    match self.wake(k) {
                        Wake::Always => return Wake::Always,
                        Wake::On(needs, often) => {
                            sum = sum.saturating_add(often);
                            for n in needs {
                                if !all.contains(&n) {
                                    all.push(n);
                                }
                            }
                        }
                    }
                }
                Wake::On(all, sum)
            }
            Some(&Node::Atom(a)) => {
                let Some(atom) = self.engine.atoms.get(a as usize) else {
                    return Wake::Always;
                };
                if !atom.test.is_scanned() || self.regexes.iter().any(|(r, _)| *r == a) {
                    let often = if atom.field <= SEVERITY { 1000 } else { 100 };
                    return Wake::On(vec![Need::Field(atom.field)], often);
                }
                let often = match &atom.test {
                    // Who wrote an event says little: a busy source sends
                    // most of them.
                    _ if matches!(atom.field, SOURCE | SEVERITY) => 200,
                    Test::Text(p) if p.shape() == Shape::Equals => 10,
                    Test::Text(p) => match rarest(p.text().as_bytes()) {
                        Some(at) => 1 + commonness(p.text().as_bytes(), at),
                        None => 60,
                    },
                    _ => 1000,
                };
                Wake::On(vec![Need::Atom(a)], often)
            }
            Some(&Node::Not(_)) | None => Wake::Always,
        }
    }

    fn finish(mut self) -> Result<Engine, String> {
        let share = (REGEX_CACHE_BYTES / self.regexes.len().max(1)).clamp(16 * 1024, 256 * 1024);
        for (slot, (a, re)) in self.regexes.iter().enumerate() {
            let re = RegexBuilder::new(re)
                .dfa_cache_limit(share)
                .build()
                .map_err(|e| format!("{e}"))?;
            if let Some(atom) = self.engine.atoms.get_mut(*a as usize) {
                atom.test = Test::Regex(Box::new(re), slot);
            }
        }
        // A copy in each field's own table, so that a value is read once.
        let any = self.engine.fields.get(ANY as usize);
        let any = any.map_or_else(Vec::new, |f| f.windows.entries.clone());
        for (id, f) in self.engine.fields.iter_mut().enumerate() {
            f.whole.sort_unstable();
            if ![ANY, SOURCE, SEVERITY].contains(&u16::try_from(id).unwrap_or(ANY)) {
                f.windows.entries.extend_from_slice(&any);
            }
            f.windows.build();
        }
        self.engine.names = Names::new(self.ids);
        Ok(self.engine)
    }
}

fn number(n: usize) -> Result<u32, String> {
    u32::try_from(n)
        .ok()
        .filter(|&n| n < u32::MAX / 2)
        .ok_or_else(|| "the rules are too large".to_owned())
}

/// Field names to ids: open addressing over a table at most half full.
#[derive(Default)]
struct Names {
    slots: Vec<Option<(String, u16)>>,
}

impl Names {
    fn new(ids: HashMap<String, u16>) -> Names {
        let mut slots = Vec::new();
        if !ids.is_empty() {
            slots.resize_with((ids.len() * 2).next_power_of_two(), || None);
        }
        let mask = slots.len().wrapping_sub(1);
        for (name, id) in ids {
            let mut i = name_hash(&name) & mask;
            while let Some(slot) = slots.get_mut(i) {
                if slot.is_none() {
                    *slot = Some((name, id));
                    break;
                }
                i = (i + 1) & mask;
            }
        }
        Names { slots }
    }

    fn find(&self, name: &str) -> u16 {
        let mask = self.slots.len().wrapping_sub(1);
        let mut i = name_hash(name) & mask;
        while let Some(Some((n, id))) = self.slots.get(i) {
            if n == name {
                return *id;
            }
            i = (i + 1) & mask;
        }
        UNKNOWN
    }
}

fn name_hash(name: &str) -> usize {
    let h = name.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    (h ^ (h >> 32)) as usize
}

/// A number equal for values that are equal up to ASCII case: the length
/// and up to 8 bytes from each end.
fn whole_key(v: &[u8]) -> u64 {
    let fold = |it: &mut dyn Iterator<Item = &u8>| {
        it.take(8)
            .fold(0u64, |k, b| (k << 8) | u64::from(b.to_ascii_lowercase()))
    };
    let head = fold(&mut v.iter());
    let tail = fold(&mut v.iter().rev());
    (head ^ tail.rotate_left(29))
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add(v.len() as u64)
}

/// How common a byte is in logs, roughly, from 0.
fn byte_rank(b: u8) -> u32 {
    match b {
        b'e' | b't' | b'a' | b'o' | b'i' | b'n' | b's' | b'r' | b' ' => 7,
        b'0'..=b'9' | b'.' | b'/' | b'd' | b'l' | b'c' | b'm' | b'p' | b'u' => 5,
        b'b' | b'f' | b'g' | b'h' | b'w' | b'y' | b'v' | b'k' | b':' | b'-' | b'=' | b'_' => 3,
        b'j' | b'q' | b'x' | b'z' | b'"' | b'(' | b')' | b'[' | b']' | b',' => 2,
        _ => 1,
    }
}

fn commonness(text: &[u8], at: usize) -> u32 {
    text.iter().skip(at).take(3).map(|b| byte_rank(*b)).sum()
}

/// Where in `text` its least common three bytes start. `None` if it is
/// shorter.
fn rarest(text: &[u8]) -> Option<usize> {
    let last = text.len().checked_sub(3)?;
    (0..=last).min_by_key(|&at| commonness(text, at))
}

/// A three-byte window of one atom's text. Sorted by window.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Entry {
    window: u32,
    atom: u32,
    /// Where in the atom's text the window is.
    at: u32,
}

/// Finds which of many texts may be at each place of a value, looking at
/// three bytes at a time.
#[derive(Default)]
struct Windows {
    entries: Vec<Entry>,
    /// A bit for each window's hash: most places in a value stop here.
    bits: Vec<u64>,
    shift: u32,
}

const MIX: u32 = 0x9e37_79b1;

impl Windows {
    fn add(&mut self, text: &[u8], at: usize, atom: u32) {
        let window = text
            .iter()
            .skip(at)
            .take(3)
            .fold(0u32, |w, b| (w << 8) | u32::from(b.to_ascii_lowercase()));
        self.entries.push(Entry {
            window,
            atom,
            at: u32::try_from(at).unwrap_or(0),
        });
    }

    fn build(&mut self) {
        if self.entries.is_empty() {
            return;
        }
        self.entries.sort_unstable();
        // 32 bits per window: 3% of the places that match nothing look
        // further. At most 2^18 bits, 32 KiB.
        let bits = (self.entries.len() * 32)
            .next_power_of_two()
            .clamp(1 << 10, 1 << 18);
        self.shift = 32 - bits.trailing_zeros();
        self.bits = vec![0; bits / 64];
        for e in &self.entries {
            let h = e.window.wrapping_mul(MIX) >> self.shift;
            if let Some(b) = self.bits.get_mut((h >> 6) as usize) {
                *b |= 1 << (h & 63);
            }
        }
    }

    /// Calls `hit` with each atom that may be in `value` and where its text
    /// would start.
    fn scan(&self, value: &[u8], mut hit: impl FnMut(u32, usize)) {
        let (Some((a, rest)), false) = (value.split_first_chunk::<2>(), self.bits.is_empty())
        else {
            return;
        };
        let [a, b] = a.map(|b| u32::from(b.to_ascii_lowercase()));
        let mut w = (a << 8) | b;
        for (i, b) in rest.iter().enumerate() {
            w = ((w << 8) | u32::from(b.to_ascii_lowercase())) & 0x00ff_ffff;
            let h = w.wrapping_mul(MIX) >> self.shift;
            let word = self.bits.get((h >> 6) as usize).copied().unwrap_or(0);
            if word >> (h & 63) & 1 == 1 {
                let from = self.entries.partition_point(|e| e.window < w);
                let here = self.entries.get(from..).unwrap_or(&[]).iter();
                for e in here.take_while(|e| e.window == w) {
                    if let Some(start) = i.checked_sub(e.at as usize) {
                        hit(e.atom, start);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::sigma::{self, Body};
    use wardeon_core::{Limits, Severity};

    /// A detection's expression, under a log source that takes everything.
    fn expr(detection: &str) -> Expr {
        let mut text = "title: t\nid: t\nlogsource:\n  product: linux\ndetection:\n".to_owned();
        for l in detection.lines() {
            text.push_str("  ");
            text.push_str(l);
            text.push('\n');
        }
        match sigma::parse(&text).remove(0) {
            Ok(r) => match r.body {
                Body::Event(e) => e,
                Body::Correlation(_) => panic!("not a detection"),
            },
            Err(e) => panic!("{e}\n{text}"),
        }
    }

    fn event(message: &str, fields: &[(&str, &str)]) -> Event {
        let mut e = Event::new(1, "sshd", Limits::DEFAULT);
        e.set_message(message);
        e.set_severity(Severity::High);
        for (n, v) in fields {
            e.push_field(n, v);
        }
        e
    }

    /// Runs one detection over one event.
    fn matches(detection: &str, message: &str, fields: &[(&str, &str)]) -> bool {
        let x = expr(detection);
        let engine = Engine::new([&x]).unwrap();
        let mut s = Scratch::new();
        let e = event(message, fields);
        let first = !engine.run(&e, &mut s).is_empty();
        // Again on the same scratch: nothing may carry over.
        assert_eq!(engine.run(&event("", &[]), &mut s).is_empty(), {
            let mut fresh = Scratch::new();
            engine.run(&event("", &[]), &mut fresh).is_empty()
        });
        assert_eq!(!engine.run(&e, &mut s).is_empty(), first);
        first
    }

    #[test]
    fn fields_values_and_lists() {
        let d = "sel:\n  user.name: [root, 'adm*']\n  source.ip|startswith: 10.\ncondition: sel";
        assert!(matches(
            d,
            "",
            &[("user.name", "ROOT"), ("source.ip", "10.1.1.1")]
        ));
        assert!(matches(
            d,
            "",
            &[("user.name", "admin"), ("source.ip", "10.1.1.1")]
        ));
        assert!(!matches(
            d,
            "",
            &[("user.name", "bob"), ("source.ip", "10.1.1.1")]
        ));
        assert!(!matches(d, "", &[("user.name", "root")]));
        let all = "sel:\n  CommandLine|contains|all: [curl, '| sh']\ncondition: sel";
        assert!(matches(
            all,
            "",
            &[("process.command_line", "curl http://x | sh")]
        ));
        assert!(!matches(
            all,
            "",
            &[("process.command_line", "curl http://x")]
        ));
    }

    #[test]
    fn keywords_look_everywhere() {
        let d = "keywords:\n  - jndi\n  - 'a*b'\ncondition: keywords";
        assert!(matches(d, "x ${JNDI:ldap}", &[]));
        assert!(matches(d, "", &[("some.field", "${jndi:")]));
        assert!(matches(d, "", &[("some.field", "zaxxbz")]));
        assert!(!matches(d, "jnd", &[("jndi", "name only")]));
    }

    #[test]
    fn conditions() {
        let d = "sel_a:\n  a: 1\nsel_b:\n  b: 1\nfilter:\n  c: 1\n_x:\n  d: 1\ncondition: ";
        let run = |cond: &str, f: &[(&str, &str)]| matches(&format!("{d}{cond}"), "", f);
        let (a, b, c) = (("a", "1"), ("b", "1"), ("c", "1"));
        assert!(run("1 of sel_* and not filter", &[a]));
        assert!(!run("1 of sel_* and not filter", &[a, c]));
        assert!(run("all of sel_*", &[a, b]));
        assert!(!run("all of sel_*", &[a]));
        assert!(run("sel_a or sel_b and filter", &[a]));
        assert!(!run("(sel_a or sel_b) and filter", &[a]));
        assert!(run("not (sel_a or sel_b)", &[]));
        assert!(!run("1 of them", &[("d", "1")]));
        assert!(run("all of them", &[a, b, c]));
    }

    #[test]
    fn regex_networks_numbers_and_presence() {
        let re = "sel:\n  url|re: '^/adm[a-z]+/\\d+$'\ncondition: sel";
        assert!(matches(re, "", &[("url", "/admin/42")]));
        assert!(!matches(re, "", &[("url", "/admin/x")]));
        let ci = "sel:\n  url|re|i: 'ADMIN'\ncondition: sel";
        assert!(matches(ci, "", &[("url", "/admin")]));
        let net = "sel:\n  source.ip|cidr: [10.0.0.0/8, 'fd00::/8']\ncondition: sel";
        assert!(matches(net, "", &[("source.ip", "10.200.3.4")]));
        assert!(matches(net, "", &[("source.ip", "::ffff:10.200.3.4")]));
        assert!(matches(net, "", &[("source.ip", "fd12::1")]));
        assert!(!matches(net, "", &[("source.ip", "11.0.0.1")]));
        assert!(!matches(net, "", &[("source.ip", "10.200.3.4.evil")]));
        let any = "sel:\n  source.ip|cidr: 0.0.0.0/0\ncondition: sel";
        assert!(matches(any, "", &[("source.ip", "203.0.113.7")]));
        assert!(!matches(any, "", &[("source.ip", "fd12::1")]));
        let num = "sel:\n  code|gte: 500\n  code|lt: 600\ncondition: sel";
        assert!(matches(num, "", &[("code", "503")]));
        assert!(!matches(num, "", &[("code", "404")]) && !matches(num, "", &[("code", "x")]));
        let there = "sel:\n  a|exists: true\n  b|exists: false\n  c: null\ncondition: sel";
        assert!(matches(there, "", &[("a", "")]));
        assert!(!matches(there, "", &[("a", ""), ("c", "1")]));
        let not = "sel:\n  a|neq: 1\n  b: '*'\ncondition: sel";
        assert!(matches(not, "", &[("a", "2"), ("b", "")]));
        assert!(!matches(not, "", &[("a", "1"), ("b", "")]));
    }

    #[test]
    fn a_repeated_field_matches_on_any_of_its_values() {
        let d = "sel:\n  f|contains: needle\ncondition: sel";
        assert!(matches(d, "", &[("f", "hay"), ("f", "a needle")]));
        let glob = "sel:\n  f: 'nee*dle'\ncondition: sel";
        assert!(matches(glob, "", &[("f", "needle nee"), ("f", "needle")]));
    }

    #[test]
    fn short_texts_and_case() {
        assert!(matches(
            "s:\n  f|contains: ';;'\ncondition: s",
            "",
            &[("f", "a;;b")]
        ));
        assert!(matches(
            "s:\n  f|endswith: 'é'\ncondition: s",
            "",
            &[("f", "café")]
        ));
        assert!(!matches(
            "s:\n  f|contains|cased: ABC\ncondition: s",
            "",
            &[("f", "xabc")]
        ));
        assert!(matches(
            "s:\n  f|contains|cased: ABC\ncondition: s",
            "",
            &[("f", "xabcABC")]
        ));
        assert!(matches("s:\n  f: ''\ncondition: s", "", &[("f", "")]));
        assert!(!matches("s:\n  f: ''\ncondition: s", "", &[]));
    }

    #[test]
    fn a_rule_says_what_matched() {
        let x = expr(
            "sel:\n  user.name: root\n  source.ip|cidr: 10.0.0.0/8\nkey:\n  - failed password\nno:\n  a: 1\ncondition: sel and key and not no",
        );
        let engine = Engine::new([&x]).unwrap();
        let mut s = Scratch::new();
        let e = event(
            "Failed password x",
            &[("source.ip", "10.0.0.1"), ("user.name", "root")],
        );
        assert_eq!(engine.run(&e, &mut s), [0]);
        let why = engine.explain(0, &e, &mut s);
        let got: Vec<_> = why
            .iter()
            .map(|m| (m.field.as_str(), m.test.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("user.name", "is root"),
                ("source.ip", "is in the network the rule names"),
                ("message", "contains failed password"),
            ]
        );
    }

    #[test]
    fn only_rules_with_nothing_to_find_run_on_every_event() {
        let quiet = expr("s:\n  f|contains: abc\nn:\n  g: 1\ncondition: s and not n");
        let regex = expr("s:\n  f|re: 'a+'\ncondition: s");
        let loud = expr("n:\n  g: 1\ncondition: not n");
        let engine = Engine::new([&quiet, &regex, &loud]).unwrap();
        assert_eq!(engine.always, [2]);
    }

    /// The straightforward meaning of a rule, to hold the engine to.
    fn naive(x: &Expr, e: &Event) -> bool {
        match x {
            Expr::And(v) => v.iter().all(|x| naive(x, e)),
            Expr::Or(v) => v.iter().any(|x| naive(x, e)),
            Expr::Not(x) => !naive(x, e),
            Expr::Test(f, c) => {
                let values: Vec<&str> = match f {
                    Field::Any => std::iter::once(e.message())
                        .chain(e.fields().map(|(_, v)| v))
                        .collect(),
                    Field::Message => vec![e.message()],
                    Field::Source => vec![e.source()],
                    Field::Severity => vec![e.severity().as_str()],
                    Field::Named(n) => e.fields().filter(|(m, _)| m == n).map(|(_, v)| v).collect(),
                };
                values.iter().any(|v| match c {
                    Check::Text(p) => p.matches(v),
                    Check::Regex(re) => Regex::new(re).unwrap().is_match(v.as_bytes()),
                    Check::Exists => true,
                    Check::Compare(o, n) => v
                        .parse::<f64>()
                        .is_ok_and(|v| compare(*o, v, n.parse().unwrap())),
                    Check::Cidr(..) => false,
                })
            }
        }
    }

    #[test]
    fn many_random_rules_agree_with_the_plain_reading() {
        let mut rng = 0xdead_beef_cafe_f00du64;
        let mut next = |n: usize| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            (rng % n as u64) as usize
        };
        const TEXTS: &[&str] = &[
            "a", "ab", "aba", "bab", "ABBA", "b*a", "a?b", "é", "abab", "", "aab",
        ];
        const MODS: &[&str] = &[
            "",
            "|contains",
            "|startswith",
            "|endswith",
            "|contains|cased",
            "|re",
        ];
        const NAMES: &[&str] = &["f", "g", "message"];
        const CONDS: &[&str] = &[
            "s0 and s1",
            "s0 or s1",
            "s0 and not s1",
            "not s0",
            "1 of s*",
            "s0 and (s1 or not s2)",
            "all of them",
            "s2 and k",
            "k or s0",
        ];
        for _ in 0..300 {
            let rules: Vec<Expr> = (0..12)
                .map(|_| {
                    let mut d = String::new();
                    for i in 0..3 {
                        let m = MODS.get(next(MODS.len())).unwrap();
                        let mut t = (*TEXTS.get(next(TEXTS.len())).unwrap()).to_owned();
                        if *m == "|re" {
                            t = t.replace(['*', '?'], ".");
                        }
                        d.push_str(&format!(
                            "s{i}:\n  {}{m}: '{t}'\n",
                            NAMES.get(next(3)).unwrap()
                        ));
                    }
                    d.push_str(&format!("k:\n  - '{}'\n", TEXTS.get(next(5)).unwrap()));
                    d.push_str(&format!(
                        "condition: {}",
                        CONDS.get(next(CONDS.len())).unwrap()
                    ));
                    expr(&d)
                })
                .collect();
            let engine = Engine::new(&rules).unwrap();
            let mut s = Scratch::new();
            for _ in 0..40 {
                let mut word = || {
                    (0..next(9))
                        .map(|_| *['a', 'b', 'A', 'B', 'é'].get(next(5)).unwrap())
                        .collect::<String>()
                };
                let (m, f, g, f2) = (word(), word(), word(), word());
                let mut fields = vec![("f", f.as_str()), ("h", "aba"), ("g", g.as_str())];
                fields.truncate(next(4));
                if next(3) == 0 {
                    fields.push(("f", &f2));
                }
                let e = event(&m, &fields);
                let want: Vec<u32> = (0u32..)
                    .zip(&rules)
                    .filter(|(_, x)| naive(x, &e))
                    .map(|(i, _)| i)
                    .collect();
                assert_eq!(engine.run(&e, &mut s), want, "{e:?}\n{rules:#?}");
            }
        }
    }
}
