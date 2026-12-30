//! RFC 8785 canonical UTF-8 for the I-JSON synchronization wire format.
//!
//! Parse untrusted text with [parse_strict] first. Once a JSON parser has
//! coalesced repeated object names, canonicalization cannot detect the loss.

use std::{collections::HashSet, sync::LazyLock};

use regex::Regex;
use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid synchronization JSON")]
    InvalidJson,
    #[error("duplicate JSON member")]
    DuplicateKey,
    #[error("invalid I-JSON string")]
    InvalidString,
    #[error("number cannot be represented without integer loss")]
    InvalidNumber,
    #[error("excessive JSON nesting")]
    Depth,
}

const MAX_DEPTH: usize = 127;

// The host JSON parser checks grammar and nesting. Revisit only raw tokens
// whose meaning could be lost during decoding: repeated keys, or numbers
// rounded to another integer (including underflow to zero).
static TOKENS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""(?:[^"\\]|\\.)*"|[{}]|-?[0-9][0-9.eE+-]*"#).expect("JSON token pattern")
});

pub fn parse_strict(source: &str) -> Result<Value, Error> {
    let value = serde_json::from_str(source).map_err(|_| Error::InvalidJson)?;
    let mut objects = Vec::new();
    for token in TOKENS.find_iter(source) {
        let raw = token.as_str();
        match raw {
            "{" => objects.push(HashSet::new()),
            "}" => {
                objects.pop();
            }
            _ if raw.starts_with('"') => {
                let s: String = serde_json::from_str(raw).map_err(|_| Error::InvalidString)?;
                validate_string(&s)?;
                if source[token.end()..].trim_start().starts_with(':')
                    && !objects.last_mut().ok_or(Error::InvalidJson)?.insert(s)
                {
                    return Err(Error::DuplicateKey);
                }
            }
            _ => {
                let n = raw.parse::<f64>().map_err(|_| Error::InvalidNumber)?;
                if !n.is_finite()
                    || (n.fract() == 0.0
                        && decimal(raw)? != decimal(ryu_js::Buffer::new().format_finite(n))?)
                {
                    return Err(Error::InvalidNumber);
                }
            }
        }
    }
    Ok(value)
}

// Normalize a decimal to significant digits and scale, ignoring sign. The
// JSON parser preserves sign except for zero, which JCS always writes as 0.
fn decimal(raw: &str) -> Result<(String, i64), Error> {
    let (mantissa, exp) = raw
        .trim_start_matches('-')
        .split_once(['e', 'E'])
        .unwrap_or((raw.trim_start_matches('-'), "0"));
    let digits = mantissa.replace('.', "");
    let nonzero = digits.trim_start_matches('0');
    if nonzero.is_empty() {
        return Ok((String::new(), 0));
    }
    let significant = nonzero.trim_end_matches('0');
    let fraction = mantissa.split_once('.').map_or(0, |(_, f)| f.len());
    let scale = exp.parse::<i32>().map_err(|_| Error::InvalidNumber)? as i64
        + (nonzero.len() - significant.len()) as i64
        - fraction as i64;
    Ok((significant.to_owned(), scale))
}

fn validate_string(s: &str) -> Result<(), Error> {
    if s.chars()
        .any(|c| matches!(c as u32, 0xfdd0..=0xfdef) || c as u32 & 0xffff >= 0xfffe)
    {
        return Err(Error::InvalidString);
    }
    Ok(())
}

/// Return canonical bytes for a validated JSON data model.
pub fn canonicalize(value: &Value) -> Result<Vec<u8>, Error> {
    let mut out = String::new();
    append(value, &mut out, 0)?;
    Ok(out.into_bytes())
}

fn quoted(value: &str, out: &mut String) -> Result<(), Error> {
    validate_string(value)?;
    out.push_str(&serde_json::to_string(value).map_err(|_| Error::InvalidString)?);
    Ok(())
}

fn append(value: &Value, out: &mut String, depth: usize) -> Result<(), Error> {
    if depth >= MAX_DEPTH && (value.is_object() || value.is_array()) {
        return Err(Error::Depth);
    }
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::String(s) => quoted(s, out)?,
        Value::Number(n) => {
            let f = n
                .as_f64()
                .filter(|f| f.is_finite())
                .ok_or(Error::InvalidNumber)?;
            let mut buffer = ryu_js::Buffer::new();
            let repr = buffer.format_finite(f);
            if !n.is_f64() && f.abs() > 9_007_199_254_740_991.0 && repr != n.to_string() {
                return Err(Error::InvalidNumber);
            }
            out.push_str(repr);
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i != 0 {
                    out.push(',');
                }
                append(item, out, depth + 1)?;
            }
            out.push(']');
        }
        Value::Object(obj) => {
            let mut entries: Vec<_> = obj.iter().collect();
            entries.sort_unstable_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push('{');
            for (i, (name, item)) in entries.iter().enumerate() {
                if i != 0 {
                    out.push(',');
                }
                quoted(name, out)?;
                out.push(':');
                append(item, out, depth + 1)?;
            }
            out.push('}');
        }
    }
    Ok(())
}
