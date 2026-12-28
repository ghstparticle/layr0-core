//! RFC 8785 JSON Canonicalization Scheme (JCS).
//!
//! Produces deterministic UTF-8 JSON bytes compliant with RFC 8785:
//! - No insignificant whitespace.
//! - Object keys sorted lexicographically by **UTF-16 code units** (§3.2.3),
//!   matching ECMAScript code-unit ordering (surrogate pairs `0xD800..=0xDFFF`
//!   sort before BMP codepoints `0xE000..=0xFFFF`).
//! - Strings escaped strictly per §3.2.2.2 (`\"`, `\\`, `\b`, `\f`, `\n`, `\r`,
//!   `\t`, lowercase `\u00xx` for other control characters `0x00..=0x1F`, literal
//!   UTF-8 for all other Unicode scalar values).
//! - Numbers formatted strictly per ECMAScript `Number::toString` (§3.2.2.3 /
//!   ES2015 §7.1.12.1), rejecting `NaN` and `±Infinity`.
//! - Security hardening: [`parse_json_no_duplicate_keys`] rejects duplicate JSON
//!   object keys at any nesting level and keys `serde_json` reserves for itself, and
//!   recursion depth is bounded by [`MAX_JCS_DEPTH`] (`128`) during both parsing and
//!   canonical serialization.

use std::fmt;

use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::Serialize;
use serde_json::{Map, Number, Value};

use crate::error::{Result, SdkError};

/// Maximum JSON container nesting depth permitted during strict parsing and JCS serialization.
pub const MAX_JCS_DEPTH: usize = 128;

/// Prefix of the object keys `serde_json` uses internally for `RawValue` and `Number`.
///
/// With its `raw_value` feature on, which any crate in the build can cause (`axum` does),
/// decoding a `Value` replaces `{"$serde_json::private::RawValue": "<json>"}` with the parsed
/// `<json>`. Callers here hash or verify the strict `Value` and then decode it again into
/// typed structs, so such a key would let the signed JSON and the decoded JSON differ.
const SERDE_JSON_RESERVED_PREFIX: &str = "$serde_json::private::";

/// Parse raw JSON text into a `serde_json::Value` while **rejecting duplicate object keys**
/// at any nesting level, rejecting trailing bytes, and enforcing [`MAX_JCS_DEPTH`].
///
/// Also rejects any object key starting with `$serde_json::private::`. It is valid JSON, but
/// `serde_json` can give it another meaning when the returned `Value` is decoded again.
pub fn parse_json_no_duplicate_keys(raw: &str) -> Result<Value> {
    let mut de = serde_json::Deserializer::from_str(raw);
    let value = StrictValueSeed { depth: 0 }
        .deserialize(&mut de)
        .map_err(|e| SdkError::Deserialization(format!("strict JSON parse failed: {e}")))?;
    de.end()
        .map_err(|e| SdkError::Deserialization(format!("trailing JSON tokens: {e}")))?;
    Ok(value)
}

struct StrictValueSeed {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for StrictValueSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if self.depth > MAX_JCS_DEPTH {
            return Err(serde::de::Error::custom(format!(
                "JSON nesting depth exceeds maximum {MAX_JCS_DEPTH}"
            )));
        }
        deserializer.deserialize_any(StrictValueVisitor { depth: self.depth })
    }
}

struct StrictValueVisitor {
    depth: usize,
}

impl<'de> Visitor<'de> for StrictValueVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, v: bool) -> std::result::Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> std::result::Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> std::result::Result<Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> std::result::Result<Value, E>
    where
        E: serde::de::Error,
    {
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON float"))
    }

    fn visit_str<E>(self, v: &str) -> std::result::Result<Value, E> {
        Ok(Value::String(v.to_string()))
    }

    fn visit_string<E>(self, v: String) -> std::result::Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_none<E>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let next_depth = self.depth + 1;
        if next_depth > MAX_JCS_DEPTH {
            return Err(serde::de::Error::custom(format!(
                "JSON nesting depth exceeds maximum {MAX_JCS_DEPTH}"
            )));
        }
        let mut vec = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictValueSeed { depth: next_depth })? {
            vec.push(elem);
        }
        Ok(Value::Array(vec))
    }

    fn visit_map<A>(self, mut access: A) -> std::result::Result<Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let next_depth = self.depth + 1;
        if next_depth > MAX_JCS_DEPTH {
            return Err(serde::de::Error::custom(format!(
                "JSON nesting depth exceeds maximum {MAX_JCS_DEPTH}"
            )));
        }
        let mut map = Map::new();
        while let Some(key) = access.next_key::<String>()? {
            if key.starts_with(SERDE_JSON_RESERVED_PREFIX) {
                return Err(serde::de::Error::custom(format!(
                    "reserved JSON object key '{key}'"
                )));
            }
            let val = access.next_value_seed(StrictValueSeed { depth: next_depth })?;
            if map.contains_key(&key) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate JSON object key '{key}'"
                )));
            }
            map.insert(key, val);
        }
        Ok(Value::Object(map))
    }
}

/// Canonicalize any `Serialize` value to RFC 8785 JCS UTF-8 bytes.
pub fn to_jcs_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    let json_val = serde_json::to_value(value)
        .map_err(|e| SdkError::Serialization(format!("JCS value conversion failed: {e}")))?;
    canonicalize_value(&json_val)
}

/// Canonicalize any `Serialize` value to an RFC 8785 JCS string.
pub fn to_jcs_string<T: Serialize + ?Sized>(value: &T) -> Result<String> {
    let bytes = to_jcs_bytes(value)?;
    String::from_utf8(bytes)
        .map_err(|e| SdkError::Serialization(format!("JCS output was not UTF-8: {e}")))
}

/// Canonicalize a `serde_json::Value` to RFC 8785 JCS UTF-8 bytes, enforcing [`MAX_JCS_DEPTH`].
pub fn canonicalize_value(value: &Value) -> Result<Vec<u8>> {
    let mut out = String::new();
    write_value(value, &mut out, 0)?;
    Ok(out.into_bytes())
}

/// Parse raw JSON text (rejecting duplicate object keys and excessive nesting depth)
/// and canonicalize it to RFC 8785 JCS UTF-8 bytes.
pub fn canonicalize_json_str(raw: &str) -> Result<Vec<u8>> {
    let value = parse_json_no_duplicate_keys(raw)?;
    canonicalize_value(&value)
}

fn write_value(value: &Value, out: &mut String, depth: usize) -> Result<()> {
    if depth > MAX_JCS_DEPTH {
        return Err(SdkError::Serialization(format!(
            "JCS nesting depth exceeds maximum {MAX_JCS_DEPTH}"
        )));
    }
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(num) => write_number(num, out)?,
        Value::String(s) => write_string(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out, depth + 1)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            // RFC 8785 §3.2.3: Sort properties by UTF-16 code units.
            let mut entries: Vec<(&str, &Value)> =
                map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));

            out.push('{');
            for (i, (k, v)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_value(v, out, depth + 1)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// RFC 8785 §3.2.2.2 string serialization.
fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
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

/// RFC 8785 §3.2.2.3 / ES2015 §7.1.12.1 number serialization.
fn write_number(num: &serde_json::Number, out: &mut String) -> Result<()> {
    // Preserve exact integer representation for safe IEEE-754 integers (|n| <= 2^53)
    // and fall back to IEEE-754 f64 ES2015 formatting for all other numbers.
    const MAX_SAFE_INT: u64 = 9_007_199_254_740_992; // 2^53
    if let Some(i) = num.as_i64() {
        if i.unsigned_abs() <= MAX_SAFE_INT {
            use std::fmt::Write as _;
            let _ = write!(out, "{i}");
            return Ok(());
        }
    } else if let Some(u) = num.as_u64() {
        if u <= MAX_SAFE_INT {
            use std::fmt::Write as _;
            let _ = write!(out, "{u}");
            return Ok(());
        }
    }

    let f = num
        .as_f64()
        .ok_or_else(|| SdkError::Serialization(format!("non-representable JCS number: {num}")))?;
    write_es_f64(f, out)
}

/// Format an IEEE 754 `f64` strictly according to ES2015 §7.1.12.1 (RFC 8785 §3.2.2.3).
pub fn write_es_f64(f: f64, out: &mut String) -> Result<()> {
    if !f.is_finite() {
        return Err(SdkError::Serialization(
            "JCS rejects NaN and Infinity numbers".into(),
        ));
    }
    // Step 2: +0 and -0 serialize identically as "0".
    if f == 0.0 {
        out.push('0');
        return Ok(());
    }
    if f.is_sign_negative() {
        out.push('-');
    }
    let abs = f.abs();

    // `serde_json` uses shortest round-trip IEEE 754 decimal formatting (zmij/ryu),
    // which matches ES2015 §7.1.12.1 step 5 (shortest decimal with even tie-break).
    let raw = serde_json::to_string(&abs)
        .map_err(|e| SdkError::Serialization(format!("f64 shortest-decimal failed: {e}")))?;

    let (digits, n) = parse_shortest_decimal(&raw)?;
    let k = digits.len() as i32;

    if k <= n && n <= 21 {
        // Step 6: digits followed by (n - k) '0's
        out.push_str(&digits);
        for _ in 0..(n - k) {
            out.push('0');
        }
    } else if 0 < n && n <= 21 {
        // Step 7: first n digits, '.', remaining (k - n) digits
        let split = n as usize;
        out.push_str(&digits[..split]);
        out.push('.');
        out.push_str(&digits[split..]);
    } else if -6 < n && n <= 0 {
        // Step 8: "0.", (-n) '0's, digits
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        // Steps 9 & 10: scientific notation
        let exp = n - 1;
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        if exp >= 0 {
            out.push('+');
            use std::fmt::Write as _;
            let _ = write!(out, "{exp}");
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "{exp}");
        }
    }
    Ok(())
}

/// Convert a positive shortest-decimal string (e.g. `"1.5e-7"`, `"123.0"`, `"0.002"`)
/// into `(significant_digits_without_leading_or_trailing_zeros, n)` where
/// `value = 0.<digits> * 10^n`.
fn parse_shortest_decimal(raw: &str) -> Result<(String, i32)> {
    let (mantissa, exp_part) = match raw.find(['e', 'E']) {
        Some(idx) => {
            let exp: i32 = raw[idx + 1..].parse().map_err(|e| {
                SdkError::Serialization(format!(
                    "invalid exponent in shortest decimal '{raw}': {e}"
                ))
            })?;
            (&raw[..idx], exp)
        }
        None => (raw, 0),
    };

    let mut digits = String::with_capacity(mantissa.len());
    let mut int_digits: i32 = 0;
    let mut seen_dot = false;
    for ch in mantissa.chars() {
        if ch == '.' {
            seen_dot = true;
            continue;
        }
        if !ch.is_ascii_digit() {
            return Err(SdkError::Serialization(format!(
                "unexpected character in decimal '{raw}'"
            )));
        }
        if !seen_dot {
            int_digits += 1;
        }
        digits.push(ch);
    }

    // Strip leading zeros and adjust decimal point position `n`.
    let leading_zeros = digits.bytes().take_while(|&b| b == b'0').count();
    let trimmed = &digits[leading_zeros..];
    let trimmed = trimmed.trim_end_matches('0');
    if trimmed.is_empty() {
        return Ok(("0".to_string(), 1));
    }
    let n = int_digits - (leading_zeros as i32) + exp_part;
    Ok((trimmed.to_string(), n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negative_zero_becomes_zero() {
        let mut s = String::new();
        write_es_f64(-0.0, &mut s).unwrap();
        assert_eq!(s, "0");
    }

    #[test]
    fn rejects_non_finite() {
        let mut s = String::new();
        assert!(write_es_f64(f64::NAN, &mut s).is_err());
        assert!(write_es_f64(f64::INFINITY, &mut s).is_err());
        assert!(write_es_f64(f64::NEG_INFINITY, &mut s).is_err());
    }

    #[test]
    fn utf16_key_ordering_surrogates_before_e000() {
        // U+1F600 (😀) = UTF-16 [0xD83D, 0xDE00] < U+FB33 (דּ) = UTF-16 [0xFB33]
        // even though in UTF-8, U+1F600 (F0 9F 98 80) > U+FB33 (EF AC B3)!
        let val = serde_json::json!({
            "\u{fb33}": "b",
            "\u{1f600}": "a"
        });
        let jcs = to_jcs_string(&val).unwrap();
        assert_eq!(jcs, "{\"😀\":\"a\",\"\u{fb33}\":\"b\"}");
    }

    #[test]
    fn rejects_duplicate_json_keys_and_excessive_nesting() {
        assert!(canonicalize_json_str(r#"{"a":1,"a":2}"#).is_err());
        assert!(canonicalize_json_str(r#"{"outer":{"k":"x","k":"y"}}"#).is_err());
        assert!(parse_json_no_duplicate_keys(r#"{"a":1,"b":2}"#).is_ok());

        let deep = "[".repeat(MAX_JCS_DEPTH + 2) + &"]".repeat(MAX_JCS_DEPTH + 2);
        assert!(canonicalize_json_str(&deep).is_err());

        // Also test write_value depth limit directly on an in-memory Value tree.
        let mut v = Value::Null;
        for _ in 0..=(MAX_JCS_DEPTH + 1) {
            v = Value::Array(vec![v]);
        }
        assert!(canonicalize_value(&v).is_err());
    }

    /// Rejected whether or not `serde_json`'s `raw_value` feature is on in this build.
    #[test]
    fn rejects_keys_serde_json_reserves() {
        for raw in [
            r#"{"$serde_json::private::RawValue":12}"#,
            r#"{"$serde_json::private::RawValue":"{\"a\":1,\"a\":2}"}"#,
            r#"{"\u0024serde_json::private::RawValue":"1"}"#,
            r#"{"$serde_json::private::Number":"12"}"#,
            // `Map` sorts its keys, so a later member can come first when decoded again.
            r#"{"a":[{"b":1,"$serde_json::private::RawValue":"1"}]}"#,
        ] {
            let err = parse_json_no_duplicate_keys(raw).expect_err(raw);
            assert!(
                err.to_string().contains("reserved JSON object key"),
                "{err}"
            );
        }
        // Only the key is reserved, and only with the full prefix.
        for raw in [
            r#"{"a":"$serde_json::private::RawValue"}"#,
            r#"{"$serde_json":1,"$ref":2}"#,
        ] {
            parse_json_no_duplicate_keys(raw).expect(raw);
        }
    }
}
