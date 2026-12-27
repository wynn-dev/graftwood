//! The text property-list dialect written by Xcode.
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value};
use std::collections::BTreeMap;

pub struct Document {
    pub data: Value,
    lines: BTreeMap<String, usize>,
}

impl Document {
    pub fn parse(text: &str) -> Result<Self> {
        let mut p = Parser { rest: text.trim_start_matches('\u{feff}'), line: 1, lines: BTreeMap::new() };
        let data = p
            .value(0)
            .and_then(|v| {
                p.space()?;
                ensure!(p.rest.is_empty(), "unexpected text after project");
                Ok(v)
            })
            .map_err(|e| anyhow::anyhow!("line {}: {e}", p.line))?;
        Ok(Self { data, lines: p.lines })
    }

    pub fn at(&self, id: &str) -> String {
        format!("line {} ({id})", self.lines.get(id).unwrap_or(&1))
    }

    pub fn get(&self, id: &str) -> Result<&Value> {
        self.data["objects"].get(id).with_context(|| format!("missing object {id}"))
    }

    pub fn expect(&self, id: &str, isa: &str) -> Result<&Value> {
        let value = self.get(id)?;
        ensure!(value["isa"] == isa, "{}: expected {isa}, found {}", self.at(id), value["isa"]);
        Ok(value)
    }
}

pub trait Fields {
    fn field(&self, key: &str) -> Result<&str>;
    fn ids(&self, key: &str) -> Result<Vec<&str>>;
}

impl Fields for Value {
    fn field(&self, key: &str) -> Result<&str> {
        self[key].as_str().with_context(|| format!("expected string {key}"))
    }

    fn ids(&self, key: &str) -> Result<Vec<&str>> {
        let Some(value) = self.get(key) else {
            return Ok(vec![]);
        };
        value
            .as_array()
            .with_context(|| format!("expected array {key}"))?
            .iter()
            .map(|v| v.as_str().with_context(|| format!("expected string in {key}")))
            .collect()
    }
}

struct Parser<'a> {
    rest: &'a str,
    line: usize,
    lines: BTreeMap<String, usize>,
}

impl Parser<'_> {
    fn take(&mut self, n: usize) {
        self.line += self.rest[..n].bytes().filter(|b| *b == b'\n').count();
        self.rest = &self.rest[n..];
    }

    fn space(&mut self) -> Result<()> {
        loop {
            self.take(self.rest.len() - self.rest.trim_start().len());
            if self.rest.starts_with("//") {
                self.take(self.rest.find('\n').unwrap_or(self.rest.len()));
            } else if let Some(after) = self.rest.strip_prefix("/*") {
                self.take(after.find("*/").context("unterminated block comment")? + 4);
            } else {
                return Ok(());
            }
        }
    }

    fn eat(&mut self, c: char) -> Result<bool> {
        self.space()?;
        if self.rest.starts_with(c) {
            self.take(1);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn character(&mut self) -> Result<char> {
        let c = self.rest.chars().next().context("unterminated quoted string")?;
        self.take(c.len_utf8());
        Ok(c)
    }

    fn word(&mut self) -> Result<String> {
        if self.eat('"')? {
            let mut s = String::new();
            loop {
                s.push(match self.character()? {
                    '"' => break,
                    '\\' => match self.character()? {
                        'n' => '\n',
                        't' => '\t',
                        'r' => '\r',
                        'U' => {
                            let digits = self.rest.get(..4).context("invalid Unicode escape")?;
                            let n = u32::from_str_radix(digits, 16).context("invalid Unicode escape")?;
                            self.take(4);
                            char::from_u32(n).context("unsupported Unicode escape")?
                        }
                        c @ ('\\' | '"' | '\'') => c,
                        c => bail!("unsupported escape \\{c}"),
                    },
                    c => c,
                });
            }
            return Ok(s);
        }
        let count =
            self.rest.bytes().take_while(|c| c.is_ascii_alphanumeric() || b"_$./+-".contains(c)).count();
        ensure!(count > 0, "expected a name or quoted string");
        let s = self.rest[..count].to_owned();
        self.take(count);
        Ok(s)
    }

    fn value(&mut self, depth: usize) -> Result<Value> {
        ensure!(depth < 96, "property list nested too deeply");
        if self.eat('{')? {
            let mut entries = Map::new();
            while !self.eat('}')? {
                let line = self.line;
                let key = self.word()?;
                ensure!(self.eat('=')?, "expected '=' after {key}");
                let value = self.value(depth + 1)?;
                ensure!(self.eat(';')?, "expected ';' after {key}");
                if depth == 1 {
                    self.lines.insert(key.clone(), line);
                }
                ensure!(!entries.contains_key(&key), "duplicate key {key}");
                entries.insert(key, value);
            }
            Ok(Value::Object(entries))
        } else if self.eat('(')? {
            let mut entries = vec![];
            while !self.eat(')')? {
                entries.push(self.value(depth + 1)?);
                if !self.eat(',')? {
                    ensure!(self.eat(')')?, "expected ',' or ')'");
                    break;
                }
            }
            Ok(Value::Array(entries))
        } else {
            Ok(Value::String(self.word()?))
        }
    }
}
