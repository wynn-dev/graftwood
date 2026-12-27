//! What a command tells its caller: steps with timings, facts, and one result.
//!
//! People get plain lines. With `--json` standard output carries exactly one JSON object and
//! nothing else, whether the command worked or not.

use std::time::Instant;

use serde_json::{Map, Value, json};

use crate::error::{Error, Result};

pub struct Report {
    command: &'static str,
    json: bool,
    started: Instant,
    steps: Vec<(String, f64)>,
    facts: Map<String, Value>,
}

impl Report {
    pub fn new(command: &'static str, json: bool) -> Self {
        Self { command, json, started: Instant::now(), steps: Vec::new(), facts: Map::new() }
    }

    pub(crate) fn is_json(&self) -> bool {
        self.json
    }

    /// Runs one step and records how long it took, also when it fails.
    pub fn step<T>(&mut self, name: &str, work: impl FnOnce() -> Result<T>) -> Result<T> {
        let started = Instant::now();
        let result = work();
        let seconds = started.elapsed().as_secs_f64();
        if !self.json && result.is_ok() {
            println!("{name:<28} {seconds:>8.3} s");
        }
        self.steps.push((name.into(), seconds));
        result
    }

    /// A line on standard error for people who wait. `--json` leaves it out.
    pub fn progress(&self, line: &str) {
        if !self.json {
            eprintln!("{line}");
        }
    }

    /// One result, under a name that scripts can rely on.
    pub fn fact(&mut self, key: &str, value: impl Into<Value>) {
        let value = value.into();
        if !self.json {
            print_fact(key, &value, 0);
        }
        self.facts.insert(key.into(), value);
    }

    /// Prints the outcome and returns the process's exit code.
    pub fn finish(self, result: Result<String>) -> u8 {
        let seconds = self.started.elapsed().as_secs_f64();
        let code = result.as_ref().err().map_or(0, exit_code);
        if !self.json {
            match result {
                Ok(line) => println!("{line} ({seconds:.3} s)"),
                Err(e) => eprintln!("gw {}: {e}", self.command),
            }
            return code;
        }
        let mut out = Map::new();
        out.insert("command".into(), self.command.into());
        out.insert("ok".into(), result.is_ok().into());
        out.extend(self.facts);
        if let Err(e) = result {
            let mut error = json!({ "code": e.code, "message": e.message });
            if let (Some(Value::Object(data)), Some(error)) = (e.data, error.as_object_mut()) {
                error.extend(data);
            }
            out.insert("error".into(), error);
        }
        let round = |s: f64| (s * 1000.0).round() / 1000.0;
        let steps = self.steps.iter().map(|(name, s)| json!({ "name": name, "seconds": round(*s) }));
        out.insert("steps".into(), steps.collect());
        out.insert("seconds".into(), round(seconds).into());
        println!("{}", Value::Object(out));
        code
    }
}

/// 1 for any failure, 2 for wrong options, 3 when the wait ran out but the work goes on.
fn exit_code(error: &Error) -> u8 {
    match error.code {
        "usage" => 2,
        "timeout" => 3,
        _ => 1,
    }
}

fn print_fact(key: &str, value: &Value, depth: usize) {
    let indent = "  ".repeat(depth);
    let name = key.replace('_', " ");
    match value {
        Value::Null => {}
        Value::Array(items) => {
            for item in items {
                print_fact(key, item, depth);
            }
        }
        Value::Object(map) => {
            println!("{indent}{name}:");
            for (key, value) in map {
                print_fact(key, value, depth + 1);
            }
        }
        Value::String(text) => println!("{indent}{name}: {text}"),
        other => println!("{indent}{name}: {other}"),
    }
}
