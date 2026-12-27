//! Bounded, pure-Rust RFC-8259 JSON parser and serializer.
//!
//! Enforces an explicit recursion depth bound (`MAX_JSON_DEPTH`) and avoids
//! panics or `unsafe` code so untrusted CloudKit payloads cannot exhaust the
//! stack or trigger unchecked indexing.

use std::collections::BTreeMap;

/// Maximum allowed nesting depth for arrays and objects.
pub const MAX_JSON_DEPTH: usize = 64;

/// Structured JSON parse error (deliberately omits raw input slices).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JsonError {
    InvalidUtf8,
    UnexpectedEof,
    UnexpectedToken,
    InvalidEscape,
    InvalidNumber,
    TrailingCharacters,
    DepthLimitExceeded,
}

impl std::fmt::Display for JsonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidUtf8 => "invalid UTF-8 in JSON payload",
            Self::UnexpectedEof => "unexpected end of JSON input",
            Self::UnexpectedToken => "unexpected token in JSON input",
            Self::InvalidEscape => "invalid escape sequence in JSON string",
            Self::InvalidNumber => "invalid number in JSON input",
            Self::TrailingCharacters => "trailing characters after JSON value",
            Self::DepthLimitExceeded => "JSON nesting depth limit exceeded",
        })
    }
}

impl std::error::Error for JsonError {}

/// Representation of a parsed JSON value.
///
/// Object keys use `BTreeMap` for deterministic serialization order.
#[derive(Clone, Debug, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(i) => Some(*i),
            Self::Float(fl) => {
                if fl.is_finite()
                    && fl.fract() == 0.0
                    && *fl >= (i64::MIN as f64)
                    && *fl <= (i64::MAX as f64)
                {
                    Some(*fl as i64)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Coerces finite floating-point numbers by truncation only when within `i64` bounds.
    pub fn as_i64_truncating(&self) -> Option<i64> {
        match self {
            Self::Int(i) => Some(*i),
            Self::Float(fl) => {
                if fl.is_finite() && *fl >= (i64::MIN as f64) && *fl < (i64::MAX as f64) {
                    Some(*fl as i64)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?.get(key)
    }

    /// Serializes this value into compact, deterministic RFC-8259 JSON bytes.
    pub fn to_json_bytes(&self) -> Vec<u8> {
        let mut out = String::new();
        self.write_json(&mut out);
        out.into_bytes()
    }

    /// Serializes this value into a compact, deterministic RFC-8259 JSON string.
    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    fn write_json(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Int(i) => {
                use std::fmt::Write as _;
                let _ = write!(out, "{i}");
            }
            Self::Float(fl) => {
                if fl.is_finite() {
                    use std::fmt::Write as _;
                    let _ = write!(out, "{fl}");
                } else {
                    out.push_str("null");
                }
            }
            Self::String(s) => write_escaped_string(s, out),
            Self::Array(items) => {
                out.push('[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    item.write_json(out);
                }
                out.push(']');
            }
            Self::Object(map) => {
                out.push('{');
                for (idx, (k, v)) in map.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    write_escaped_string(k, out);
                    out.push(':');
                    v.write_json(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_escaped_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Parses UTF-8 JSON bytes with strict depth limits.
pub fn parse_bytes(input: &[u8]) -> Result<JsonValue, JsonError> {
    let text = std::str::from_utf8(input).map_err(|_| JsonError::InvalidUtf8)?;
    parse_str(text)
}

/// Parses a JSON string with strict depth limits.
pub fn parse_str(input: &str) -> Result<JsonValue, JsonError> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(JsonError::TrailingCharacters);
    }
    Ok(val)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > MAX_JSON_DEPTH {
            return Err(JsonError::DepthLimitExceeded);
        }
        self.skip_ws();
        let b = self.peek().ok_or(JsonError::UnexpectedEof)?;
        match b {
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::String),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(JsonError::UnexpectedToken),
        }
    }

    fn parse_literal(&mut self, expected: &[u8], value: JsonValue) -> Result<JsonValue, JsonError> {
        let end = self
            .pos
            .checked_add(expected.len())
            .ok_or(JsonError::UnexpectedEof)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(JsonError::UnexpectedEof)?;
        if slice == expected {
            self.pos = end;
            Ok(value)
        } else {
            Err(JsonError::UnexpectedToken)
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > MAX_JSON_DEPTH {
            return Err(JsonError::DepthLimitExceeded);
        }
        // Consume '['
        self.bump();
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.bump();
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b']') => return Ok(JsonValue::Array(items)),
                Some(_) => return Err(JsonError::UnexpectedToken),
                None => return Err(JsonError::UnexpectedEof),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        if depth > MAX_JSON_DEPTH {
            return Err(JsonError::DepthLimitExceeded);
        }
        // Consume '{'
        self.bump();
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.bump();
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(JsonError::UnexpectedToken);
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bump() != Some(b':') {
                return Err(JsonError::UnexpectedToken);
            }
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.bump() {
                Some(b',') => continue,
                Some(b'}') => return Ok(JsonValue::Object(map)),
                Some(_) => return Err(JsonError::UnexpectedToken),
                None => return Err(JsonError::UnexpectedEof),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        if self.bump() != Some(b'"') {
            return Err(JsonError::UnexpectedToken);
        }
        let mut out = String::new();
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    self.bump();
                    return Ok(out);
                }
                b'\\' => {
                    self.bump();
                    let esc = self.bump().ok_or(JsonError::UnexpectedEof)?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // High surrogate must be followed by \uXXXX low surrogate.
                                if self.bump() != Some(b'\\') || self.bump() != Some(b'u') {
                                    return Err(JsonError::InvalidEscape);
                                }
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(JsonError::InvalidEscape);
                                }
                                let combined = 0x10000
                                    + (((code as u32) - 0xD800) << 10)
                                    + ((low as u32) - 0xDC00);
                                let ch =
                                    char::from_u32(combined).ok_or(JsonError::InvalidEscape)?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(JsonError::InvalidEscape);
                            } else {
                                let ch =
                                    char::from_u32(code as u32).ok_or(JsonError::InvalidEscape)?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(JsonError::InvalidEscape),
                    }
                }
                0x00..=0x1F => return Err(JsonError::InvalidEscape),
                _ => {
                    // Copy a contiguous run of unescaped UTF-8 bytes.
                    let start = self.pos;
                    while let Some(next_b) = self.peek() {
                        if next_b == b'"' || next_b == b'\\' || next_b < 0x20 {
                            break;
                        }
                        self.pos += 1;
                    }
                    let slice = self
                        .bytes
                        .get(start..self.pos)
                        .ok_or(JsonError::InvalidUtf8)?;
                    let chunk = std::str::from_utf8(slice).map_err(|_| JsonError::InvalidUtf8)?;
                    out.push_str(chunk);
                }
            }
        }
        Err(JsonError::UnexpectedEof)
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
        let mut acc: u16 = 0;
        for _ in 0..4 {
            let b = self.bump().ok_or(JsonError::UnexpectedEof)?;
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(JsonError::InvalidEscape),
            };
            acc = (acc << 4) | digit;
        }
        Ok(acc)
    }

    fn parse_number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.bump();
        }
        match self.peek() {
            Some(b'0') => {
                self.bump();
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(JsonError::InvalidNumber);
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.bump();
                }
            }
            _ => return Err(JsonError::InvalidNumber),
        }

        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.bump();
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::InvalidNumber);
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.bump();
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.bump();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.bump();
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::InvalidNumber);
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.bump();
            }
        }

        let slice = self
            .bytes
            .get(start..self.pos)
            .ok_or(JsonError::InvalidNumber)?;
        let raw = std::str::from_utf8(slice).map_err(|_| JsonError::InvalidNumber)?;

        if !is_float {
            if let Ok(i) = raw.parse::<i64>() {
                return Ok(JsonValue::Int(i));
            }
        }
        let fl = raw.parse::<f64>().map_err(|_| JsonError::InvalidNumber)?;
        if !fl.is_finite() {
            return Err(JsonError::InvalidNumber);
        }
        Ok(JsonValue::Float(fl))
    }
}
