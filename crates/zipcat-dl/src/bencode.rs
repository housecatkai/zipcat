//! Pure-Rust BitTorrent Bencode decoder & encoder with exact byte-span extraction
//! for computing bit-exact SHA-1 `info_hash` digests over `.torrent` `info` dictionaries.

use std::collections::BTreeMap;

use crate::error::{DlError, DlResult};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BVal {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<BVal>),
    Dict(BTreeMap<Vec<u8>, BVal>),
}

impl BVal {
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        self.as_int().and_then(|v| u64::try_from(v).ok())
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<String> {
        self.as_bytes()
            .map(|b| String::from_utf8_lossy(b).into_owned())
    }

    pub fn as_list(&self) -> Option<&[BVal]> {
        match self {
            Self::List(l) => Some(l),
            _ => None,
        }
    }

    pub fn as_dict(&self) -> Option<&BTreeMap<Vec<u8>, BVal>> {
        match self {
            Self::Dict(d) => Some(d),
            _ => None,
        }
    }

    pub fn dict_get(&self, key: &[u8]) -> Option<&BVal> {
        self.as_dict()?.get(key)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Int(v) => {
                out.push(b'i');
                out.extend_from_slice(v.to_string().as_bytes());
                out.push(b'e');
            }
            Self::Bytes(b) => {
                out.extend_from_slice(b.len().to_string().as_bytes());
                out.push(b':');
                out.extend_from_slice(b);
            }
            Self::List(items) => {
                out.push(b'l');
                for item in items {
                    item.encode_into(out);
                }
                out.push(b'e');
            }
            Self::Dict(map) => {
                out.push(b'd');
                for (k, v) in map {
                    out.extend_from_slice(k.len().to_string().as_bytes());
                    out.push(b':');
                    out.extend_from_slice(k);
                    v.encode_into(out);
                }
                out.push(b'e');
            }
        }
    }
}

/// Decoded top-level Bencode value + optional raw byte range `(start, end)` of its `"info"` entry.
#[derive(Debug, Clone)]
pub struct DecodedBencode {
    pub value: BVal,
    pub consumed: usize,
    pub top_info_span: Option<(usize, usize)>,
}

pub fn decode_bencode(data: &[u8]) -> DlResult<BVal> {
    Ok(decode_bencode_with_spans(data)?.value)
}

pub fn decode_bencode_prefix(data: &[u8]) -> DlResult<(BVal, usize)> {
    let d = decode_bencode_with_spans(data)?;
    Ok((d.value, d.consumed))
}

pub fn decode_bencode_with_spans(data: &[u8]) -> DlResult<DecodedBencode> {
    let mut cursor = 0usize;
    let mut info_span = None;
    let val = parse_value(data, &mut cursor, 0, true, &mut info_span)?;
    Ok(DecodedBencode {
        value: val,
        consumed: cursor,
        top_info_span: info_span,
    })
}

fn parse_value(
    data: &[u8],
    cursor: &mut usize,
    depth: usize,
    is_top_level: bool,
    info_span: &mut Option<(usize, usize)>,
) -> DlResult<BVal> {
    if depth > 64 {
        return Err(DlError::Bencode("Bencode nesting exceeds depth 64".into()));
    }
    let b = *data
        .get(*cursor)
        .ok_or_else(|| DlError::Bencode("Unexpected EOF in Bencode".into()))?;

    match b {
        b'i' => {
            *cursor += 1;
            let end_pos = data[*cursor..]
                .iter()
                .position(|&c| c == b'e')
                .ok_or_else(|| DlError::Bencode("Unterminated Bencode integer".into()))?;
            let num_str = std::str::from_utf8(&data[*cursor..*cursor + end_pos])
                .map_err(|_| DlError::Bencode("Non-UTF8 integer in Bencode".into()))?;
            let val = num_str
                .parse::<i64>()
                .map_err(|_| DlError::Bencode(format!("Invalid Bencode integer '{num_str}'")))?;
            *cursor += end_pos + 1;
            Ok(BVal::Int(val))
        }
        b'0'..=b'9' => {
            let bytes = parse_byte_string(data, cursor)?;
            Ok(BVal::Bytes(bytes))
        }
        b'l' => {
            *cursor += 1;
            let mut items = Vec::new();
            while *data
                .get(*cursor)
                .ok_or_else(|| DlError::Bencode("Unterminated Bencode list".into()))?
                != b'e'
            {
                items.push(parse_value(data, cursor, depth + 1, false, info_span)?);
            }
            *cursor += 1;
            Ok(BVal::List(items))
        }
        b'd' => {
            *cursor += 1;
            let mut map = BTreeMap::new();
            while *data
                .get(*cursor)
                .ok_or_else(|| DlError::Bencode("Unterminated Bencode dictionary".into()))?
                != b'e'
            {
                let key = parse_byte_string(data, cursor)?;
                let val_start = *cursor;
                let val = parse_value(data, cursor, depth + 1, false, info_span)?;
                let val_end = *cursor;
                if is_top_level && key == b"info" {
                    *info_span = Some((val_start, val_end));
                }
                map.insert(key, val);
            }
            *cursor += 1;
            Ok(BVal::Dict(map))
        }
        other => Err(DlError::Bencode(format!(
            "Unexpected Bencode token byte 0x{other:02x} at offset {}",
            *cursor
        ))),
    }
}

fn parse_byte_string(data: &[u8], cursor: &mut usize) -> DlResult<Vec<u8>> {
    let colon_rel = data[*cursor..]
        .iter()
        .position(|&c| c == b':')
        .ok_or_else(|| DlError::Bencode("Missing ':' in Bencode byte string".into()))?;
    let len_str = std::str::from_utf8(&data[*cursor..*cursor + colon_rel])
        .map_err(|_| DlError::Bencode("Invalid string length digits".into()))?;
    let len = len_str
        .parse::<usize>()
        .map_err(|_| DlError::Bencode(format!("Invalid string length '{len_str}'")))?;
    let start = *cursor + colon_rel + 1;
    let end = start
        .checked_add(len)
        .ok_or_else(|| DlError::Bencode("Bencode byte string length overflow".into()))?;
    if end > data.len() {
        return Err(DlError::Bencode(
            "Bencode byte string truncated before declared length".into(),
        ));
    }
    *cursor = end;
    Ok(data[start..end].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bencode_roundtrip_and_info_span_extraction() {
        let mut info = BTreeMap::new();
        info.insert(b"length".to_vec(), BVal::Int(1_048_576));
        info.insert(b"name".to_vec(), BVal::Bytes(b"ubuntu.iso".to_vec()));
        info.insert(b"piece length".to_vec(), BVal::Int(262_144));
        let info_val = BVal::Dict(info);
        let raw_info = info_val.encode();

        let mut root = BTreeMap::new();
        root.insert(
            b"announce".to_vec(),
            BVal::Bytes(b"https://tracker.example.com/announce".to_vec()),
        );
        root.insert(b"info".to_vec(), info_val);
        let encoded = BVal::Dict(root).encode();

        let decoded = decode_bencode_with_spans(&encoded).expect("decode ok");
        assert_eq!(decoded.consumed, encoded.len());
        let (s, e) = decoded.top_info_span.expect("captured info span");
        assert_eq!(&encoded[s..e], raw_info.as_slice());
        assert_eq!(decoded.value.encode(), encoded);
    }
}
