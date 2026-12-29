//! Read-only subset from legacy go-core/notes_topotext.go L251–395 (GPL-3.0-only).
use crate::NotesError;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use std::io::Read;
const LIMIT: usize = 64 * 1024;
fn err() -> NotesError {
    NotesError::Malformed
}

pub(crate) fn base64_text(s: &str, limit: usize) -> Result<String, NotesError> {
    let b = base64_bytes(s, limit)?;
    safe_text(&b, limit)
}

fn base64_bytes(s: &str, limit: usize) -> Result<Vec<u8>, NotesError> {
    if s.len() > limit.saturating_mul(2) {
        return Err(NotesError::Limit);
    }
    let bytes = STANDARD
        .decode(s)
        .or_else(|_| STANDARD_NO_PAD.decode(s))
        .map_err(|_| err())?;
    if bytes.len() > limit {
        return Err(NotesError::Limit);
    }
    Ok(bytes)
}

fn safe_text(bytes: &[u8], limit: usize) -> Result<String, NotesError> {
    if bytes.len() > limit {
        return Err(NotesError::Limit);
    }
    let s = std::str::from_utf8(bytes).map_err(|_| err())?;
    if s.chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(err());
    }
    Ok(s.to_owned())
}

fn varint(bytes: &mut &[u8]) -> Result<u64, NotesError> {
    let mut out = 0u64;
    for i in 0..10 {
        let (&b, rest) = bytes.split_first().ok_or_else(err)?;
        *bytes = rest;
        if i == 9 && b > 1 {
            return Err(err());
        }
        out |= u64::from(b & 127) << (7 * i);
        if b & 128 == 0 {
            return Ok(out);
        }
    }
    Err(err())
}

fn take<'a>(bytes: &mut &'a [u8], len: usize) -> Result<&'a [u8], NotesError> {
    let data = bytes.get(..len).ok_or_else(err)?;
    *bytes = bytes.get(len..).ok_or_else(err)?;
    Ok(data)
}

fn field(mut bytes: &[u8], wanted: u64) -> Result<(&[u8], bool), NotesError> {
    let mut found = None;
    let mut count = 0;
    let mut other = false;
    while !bytes.is_empty() {
        count += 1;
        if count > 1024 {
            return Err(NotesError::Limit);
        }
        let tag = varint(&mut bytes)?;
        let num = tag >> 3;
        let typ = tag & 7;
        if num == 0 || num > 0x1fffffff {
            return Err(err());
        }
        match typ {
            0 => {
                varint(&mut bytes)?;
                other = true;
            }
            1 => {
                take(&mut bytes, 8)?;
                other = true;
            }
            2 => {
                let n = usize::try_from(varint(&mut bytes)?).map_err(|_| NotesError::Limit)?;
                let v = take(&mut bytes, n)?;
                if num == wanted {
                    if found.replace(v).is_some() {
                        return Err(err());
                    }
                } else {
                    other = true;
                }
            }
            5 => {
                take(&mut bytes, 4)?;
                other = true;
            }
            _ => return Err(err()),
        }
        if num == wanted && typ != 2 {
            return Err(err());
        }
    }
    Ok((found.ok_or_else(err)?, other))
}

pub(crate) fn decode_plain(s: &str) -> Result<(String, bool), NotesError> {
    let b = base64_bytes(s, LIMIT)?;
    if b.is_empty() {
        return Ok((String::new(), false));
    }
    let mut decoded = Vec::new();
    let raw = if b.starts_with(&[0x1f, 0x8b]) {
        flate2::read::GzDecoder::new(&b[..])
            .take((LIMIT + 1) as u64)
            .read_to_end(&mut decoded)
            .map_err(|_| err())?;
        &decoded[..]
    } else if b.len() > 1 && b[0] & 15 == 8 && (u16::from(b[0]) * 256 + u16::from(b[1])) % 31 == 0 {
        flate2::read::ZlibDecoder::new(&b[..])
            .take((LIMIT + 1) as u64)
            .read_to_end(&mut decoded)
            .map_err(|_| err())?;
        &decoded[..]
    } else {
        &b[..]
    };
    if raw.len() > LIMIT {
        return Err(NotesError::Limit);
    }
    let (container, _) = field(raw, 2)?;
    let (mergeable, _) = field(container, 3)?;
    let (text, formatting) = field(mergeable, 2)?;
    Ok((safe_text(text, LIMIT)?, formatting))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn plain_and_bad_wire() {
        let fixture = STANDARD.encode([0x12, 0x07, 0x1a, 0x05, 0x12, 0x03, b'h', b'i', b'!']);
        assert_eq!(decode_plain(&fixture), Ok(("hi!".to_owned(), false)));
        assert_eq!(decode_plain("Eg=="), Err(NotesError::Malformed));
    }
}
