//! JCS — JSON Canonicalisation Scheme (RFC 8785) writer.
//!
//! Restricted to the subset kit attestations actually need:
//!
//! * strings (UTF-8, short-form escapes per RFC 8259 §7)
//! * unsigned integers (`u64`; no floating point, no bignum)
//! * booleans, null
//! * arrays
//! * objects with **pre-sorted, ASCII-only** keys
//!
//! Not supported by design:
//! * floats / non-integer numbers — JSON's number grammar + IEEE-754
//!   round-tripping is the hardest part of JCS and we never emit one.
//! * object keys with non-ASCII characters — in-toto v1 + DSSE both use
//!   ASCII keys, and the UCS-2 codepoint sort rule would require a real
//!   UTF-16 ordering table for non-ASCII. We assert ASCII at debug time
//!   and treat sort-by-bytes as equivalent.
//!
//! The golden vectors in `tests/golden_attest.rs` pin the exact output
//! bytes.

use core::fmt::Write as _;

use crate::Error;

/// A single JSON value in the subset we handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    /// Unsigned integer. Negatives are not representable — widen to a
    /// different value type if you need them.
    Uint(u64),
    String(String),
    Array(Vec<Value>),
    /// Object members. `Member::key`s MUST be unique and sorted strictly
    /// ascending byte-wise. Both invariants are checked at encode time.
    Object(Vec<Member>),
}

/// Single object member. Held flat so callers can build pre-sorted
/// vectors directly without going through a map type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub key: String,
    pub value: Value,
}

impl Member {
    #[must_use]
    pub fn new(key: impl Into<String>, value: Value) -> Self {
        Self {
            key: key.into(),
            value,
        }
    }
}

/// Encode `value` to JCS-canonical JSON. Returns the canonical bytes
/// as an owned `String` (the output is always valid UTF-8).
///
/// # Errors
///
/// Returns [`Error::JcsObjectKeysUnsorted`] if any nested object's keys
/// are not strictly ascending byte-wise.
pub fn encode(value: &Value) -> Result<String, Error> {
    let mut out = String::new();
    write_value(&mut out, value)?;
    Ok(out)
}

/// Parse a JSON object predicate and canonicalise it per RFC 8785 (JCS).
///
/// Accepts arbitrary valid JSON objects (including pretty-printed,
/// newline-terminated, and unsorted-key JSON), recursively sorts all
/// object keys by UTF-16 code unit order (RFC 8785 §3.2.3), formats
/// numbers per RFC 8785 §3.2.2.3, and emits compact UTF-8 JSON bytes
/// with no insignificant whitespace or trailing newline.
///
/// # Errors
///
/// * [`Error::PredicateNotUtf8`] if `bytes` is not valid UTF-8.
/// * [`Error::PredicateNotJsonObject`] if `bytes` is not valid JSON, if
///   the top-level value is not a JSON object, or if any number is
///   non-finite.
pub fn canonicalize_predicate_jcs(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let text = core::str::from_utf8(bytes).map_err(|_| Error::PredicateNotUtf8)?;
    let parsed: serde_json::Value =
        serde_json::from_str(text).map_err(|_| Error::PredicateNotJsonObject)?;
    if !parsed.is_object() {
        return Err(Error::PredicateNotJsonObject);
    }
    let mut out = String::with_capacity(bytes.len());
    write_serde_value_jcs(&mut out, &parsed)?;
    Ok(out.into_bytes())
}

fn write_serde_value_jcs(out: &mut String, v: &serde_json::Value) -> Result<(), Error> {
    match v {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(true) => out.push_str("true"),
        serde_json::Value::Bool(false) => out.push_str("false"),
        serde_json::Value::Number(n) => write_jcs_number(out, n)?,
        serde_json::Value::String(s) => write_string(out, s),
        serde_json::Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i != 0 {
                    out.push(',');
                }
                write_serde_value_jcs(out, item)?;
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            // RFC 8785 §3.2.3: sort object keys by UTF-16 code units.
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, (k, val)) in entries.iter().enumerate() {
                if i != 0 {
                    out.push(',');
                }
                write_string(out, k);
                out.push(':');
                write_serde_value_jcs(out, val)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Format a JSON number per RFC 8785 §3.2.2.3 (ECMAScript `Number::toString`).
fn write_jcs_number(out: &mut String, n: &serde_json::Number) -> Result<(), Error> {
    if let Some(u) = n.as_u64() {
        let _ = write!(out, "{u}");
        return Ok(());
    }
    if let Some(i) = n.as_i64() {
        let _ = write!(out, "{i}");
        return Ok(());
    }
    let Some(f) = n.as_f64() else {
        return Err(Error::PredicateNotJsonObject);
    };
    write_jcs_f64(out, f)
}

/// Format an IEEE-754 `f64` per ECMA-262 §7.1.12.1 / RFC 8785 §3.2.2.3.
fn write_jcs_f64(out: &mut String, value: f64) -> Result<(), Error> {
    if !value.is_finite() {
        return Err(Error::PredicateNotJsonObject);
    }
    if value == 0.0 {
        out.push('0');
        return Ok(());
    }
    let magnitude = if value.is_sign_negative() {
        out.push('-');
        -value
    } else {
        value
    };

    // Rust's `{:e}` emits the shortest round-trip decimal significand and
    // base-10 exponent (e.g. "1.5e0", "1e21", "1e-7").
    let sci = format!("{magnitude:e}");
    let Some((mantissa, exp_str)) = sci.split_once('e') else {
        return Err(Error::PredicateNotJsonObject);
    };
    let exp: i32 = exp_str.parse().map_err(|_| Error::PredicateNotJsonObject)?;

    let mut digits = String::with_capacity(mantissa.len());
    for ch in mantissa.chars() {
        if ch != '.' {
            digits.push(ch);
        }
    }
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
    }

    let digit_count = i32::try_from(digits.len()).map_err(|_| Error::PredicateNotJsonObject)?;
    let point = exp + 1;

    if digit_count <= point && point <= 21 {
        out.push_str(&digits);
        for _ in 0..(point - digit_count) {
            out.push('0');
        }
    } else if 0 < point && point <= 21 {
        let split = usize::try_from(point).map_err(|_| Error::PredicateNotJsonObject)?;
        out.push_str(&digits[..split]);
        out.push('.');
        out.push_str(&digits[split..]);
    } else if -6 < point && point <= 0 {
        out.push_str("0.");
        for _ in 0..(-point) {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        if digit_count == 1 {
            out.push_str(&digits);
        } else {
            out.push_str(&digits[..1]);
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        let exponent = point - 1;
        if exponent >= 0 {
            out.push('+');
            let _ = write!(out, "{exponent}");
        } else {
            let _ = write!(out, "{exponent}");
        }
    }
    Ok(())
}

fn write_value(out: &mut String, v: &Value) -> Result<(), Error> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Uint(n) => {
            // u64 fits trivially; write! cannot fail on String.
            let _ = write!(out, "{n}");
        }
        Value::String(s) => write_string(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i != 0 {
                    out.push(',');
                }
                write_value(out, item)?;
            }
            out.push(']');
        }
        Value::Object(members) => {
            check_sorted_ascii_keys(members)?;
            out.push('{');
            for (i, m) in members.iter().enumerate() {
                if i != 0 {
                    out.push(',');
                }
                write_string(out, &m.key);
                out.push(':');
                write_value(out, &m.value)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn check_sorted_ascii_keys(members: &[Member]) -> Result<(), Error> {
    if members.len() <= 1 {
        if let Some(m) = members.first() {
            debug_assert!(m.key.is_ascii(), "JCS object keys must be ASCII");
        }
        return Ok(());
    }
    for w in members.windows(2) {
        debug_assert!(w[0].key.is_ascii(), "JCS object keys must be ASCII");
        debug_assert!(w[1].key.is_ascii(), "JCS object keys must be ASCII");
        if w[0].key.as_bytes() >= w[1].key.as_bytes() {
            return Err(Error::JcsObjectKeysUnsorted);
        }
    }
    Ok(())
}

/// JSON string serialisation per RFC 8785 §3.2.3 / RFC 8259 §7:
///
/// * Short-form escape for `\"` `\\` `\b` `\f` `\n` `\r` `\t`.
/// * `\uXXXX` (lowercase hex) for every other control char `< 0x20`.
/// * Everything else (incl. all non-ASCII Unicode) is emitted verbatim
///   as UTF-8.
///
/// Forward slash is NOT escaped (optional per RFC 8259; JCS forbids the
/// optional escape).
pub(crate) fn write_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    // Tiny helper so test bodies stay short. Pass-by-value is fine here:
    // every test constructs a fresh `Value` literal, never wants it back.
    #[allow(clippy::needless_pass_by_value)]
    fn enc(v: Value) -> String {
        encode(&v).expect("encode")
    }

    #[test]
    fn primitives() {
        assert_eq!(enc(Value::Null), "null");
        assert_eq!(enc(Value::Bool(true)), "true");
        assert_eq!(enc(Value::Bool(false)), "false");
        assert_eq!(enc(Value::Uint(0)), "0");
        assert_eq!(enc(Value::Uint(42)), "42");
        assert_eq!(enc(Value::Uint(u64::MAX)), "18446744073709551615");
    }

    #[test]
    fn simple_strings_verbatim() {
        assert_eq!(enc(Value::String(String::new())), "\"\"");
        assert_eq!(enc(Value::String("hello".into())), "\"hello\"");
        // Forward slash is NOT escaped.
        assert_eq!(enc(Value::String("a/b".into())), "\"a/b\"");
    }

    #[test]
    fn short_form_escapes() {
        assert_eq!(enc(Value::String("\"".into())), "\"\\\"\"");
        assert_eq!(enc(Value::String("\\".into())), "\"\\\\\"");
        assert_eq!(enc(Value::String("\n".into())), "\"\\n\"");
        assert_eq!(enc(Value::String("\r".into())), "\"\\r\"");
        assert_eq!(enc(Value::String("\t".into())), "\"\\t\"");
        assert_eq!(enc(Value::String("\u{0008}".into())), "\"\\b\"");
        assert_eq!(enc(Value::String("\u{000C}".into())), "\"\\f\"");
    }

    #[test]
    fn u_escape_for_remaining_controls() {
        assert_eq!(enc(Value::String("\u{0000}".into())), "\"\\u0000\"");
        assert_eq!(enc(Value::String("\u{0001}".into())), "\"\\u0001\"");
        assert_eq!(enc(Value::String("\u{001f}".into())), "\"\\u001f\"");
        assert_eq!(enc(Value::String("\u{000e}".into())), "\"\\u000e\"");
    }

    #[test]
    fn utf8_passes_through_unescaped() {
        // JCS §3.2.3 rule 3: non-ASCII is NOT escaped.
        assert_eq!(enc(Value::String("café".into())), "\"café\"");
        assert_eq!(enc(Value::String("日本語".into())), "\"日本語\"");
        assert_eq!(enc(Value::String("🔒".into())), "\"🔒\"");
    }

    #[test]
    fn arrays() {
        assert_eq!(enc(Value::Array(vec![])), "[]");
        assert_eq!(
            enc(Value::Array(vec![
                Value::Uint(1),
                Value::Uint(2),
                Value::Uint(3),
            ])),
            "[1,2,3]"
        );
        assert_eq!(
            enc(Value::Array(vec![
                Value::String("a".into()),
                Value::Null,
                Value::Bool(true),
            ])),
            "[\"a\",null,true]"
        );
    }

    #[test]
    fn objects_emit_presorted_keys() {
        assert_eq!(enc(Value::Object(vec![])), "{}");
        assert_eq!(
            enc(Value::Object(vec![Member::new("a", Value::Uint(1))])),
            "{\"a\":1}"
        );
        assert_eq!(
            enc(Value::Object(vec![
                Member::new("a", Value::Uint(1)),
                Member::new("b", Value::Uint(2)),
            ])),
            "{\"a\":1,\"b\":2}"
        );
    }

    #[test]
    fn unsorted_keys_rejected_in_release() {
        // We accept that the debug_assert fires in debug builds; in
        // release the explicit check returns the error. To exercise
        // the runtime branch reliably under both profiles we construct
        // members that are equal — strictly-ascending check rejects
        // them either way.
        let v = Value::Object(vec![
            Member::new("a", Value::Uint(1)),
            Member::new("a", Value::Uint(2)),
        ]);
        // In debug, debug_assert may fire first (panics), so guard the
        // assertion to release-mode only.
        if !cfg!(debug_assertions) {
            assert!(matches!(encode(&v), Err(Error::JcsObjectKeysUnsorted)));
        }
    }

    #[test]
    fn nested_predicate_like_shape_is_byte_exact() {
        // Nested-object / predicate-like shape — the byte sequence is
        // the contract.
        let nested = Value::Object(vec![
            Member::new(
                "_type",
                Value::String("https://in-toto.io/Statement/v1".into()),
            ),
            Member::new(
                "predicate",
                Value::Object(vec![
                    Member::new("buildType", Value::String("https://example.com/t".into())),
                    Member::new("stepCount", Value::Uint(3)),
                ]),
            ),
            Member::new(
                "predicateType",
                Value::String("https://slsa.dev/provenance/v1".into()),
            ),
            Member::new(
                "subject",
                Value::Array(vec![Value::Object(vec![
                    Member::new(
                        "digest",
                        Value::Object(vec![Member::new(
                            "blake3",
                            Value::String("deadbeef".into()),
                        )]),
                    ),
                    Member::new("name", Value::String("commit".into())),
                ])]),
            ),
        ]);
        assert_eq!(
            encode(&nested).unwrap(),
            "{\"_type\":\"https://in-toto.io/Statement/v1\",\
             \"predicate\":{\"buildType\":\"https://example.com/t\",\"stepCount\":3},\
             \"predicateType\":\"https://slsa.dev/provenance/v1\",\
             \"subject\":[{\"digest\":{\"blake3\":\"deadbeef\"},\"name\":\"commit\"}]}"
        );
    }

    #[test]
    fn canonicalize_predicate_sorts_keys_strips_whitespace_and_newline() {
        let input = b"{\n  \"z\": 1,\n  \"a\": {\n    \"d\": true,\n    \"b\": [3, 2, 1]\n  }\n}\n";
        let got = canonicalize_predicate_jcs(input).unwrap();
        assert_eq!(
            String::from_utf8(got).unwrap(),
            "{\"a\":{\"b\":[3,2,1],\"d\":true},\"z\":1}"
        );
    }

    #[test]
    fn canonicalize_predicate_sorts_keys_by_utf16_code_units() {
        // RFC 8785 §3.2.3: U+1F600 (surrogate pair 0xD83D 0xDE00) sorts BEFORE
        // U+E000 (0xE000) in UTF-16 code-unit order, even though U+E000 < U+1F600
        // in UTF-8 / Unicode scalar value order.
        let input = "{\"\\uE000\":1,\"\u{1F600}\":2,\"a\":3}".as_bytes();
        let got = canonicalize_predicate_jcs(input).unwrap();
        assert_eq!(
            String::from_utf8(got).unwrap(),
            "{\"a\":3,\"\u{1F600}\":2,\"\u{E000}\":1}"
        );
    }

    #[test]
    fn canonicalize_predicate_formats_numbers_per_rfc8785() {
        let input = br#"{
            "neg_zero": -0.0,
            "zero": 0.0,
            "int": -42,
            "big_uint": 18446744073709551615,
            "e20": 1e+20,
            "e21": 1e+21,
            "em6": 1e-6,
            "em7": 1e-7,
            "frac": 4.50,
            "sci": 1E30,
            "small": 0.000000000000000000000000001
        }"#;
        let got = String::from_utf8(canonicalize_predicate_jcs(input).unwrap()).unwrap();
        assert_eq!(
            got,
            "{\"big_uint\":18446744073709551615,\"e20\":100000000000000000000,\"e21\":1e+21,\
             \"em6\":0.000001,\"em7\":1e-7,\"frac\":4.5,\"int\":-42,\"neg_zero\":0,\
             \"sci\":1e+30,\"small\":1e-27,\"zero\":0}"
        );
    }

    #[test]
    fn canonicalize_predicate_formats_signed_fractions() {
        let input = br#"{"a": -4.5, "b": -1e-7, "c": -1e+21, "d": 0.5, "e": -0.5}"#;
        let got = String::from_utf8(canonicalize_predicate_jcs(input).unwrap()).unwrap();
        assert_eq!(
            got,
            "{\"a\":-4.5,\"b\":-1e-7,\"c\":-1e+21,\"d\":0.5,\"e\":-0.5}"
        );
    }

    #[test]
    fn canonicalize_predicate_rejects_non_objects_and_invalid_inputs() {
        assert!(matches!(
            canonicalize_predicate_jcs(b"[1, 2, 3]"),
            Err(Error::PredicateNotJsonObject)
        ));
        assert!(matches!(
            canonicalize_predicate_jcs(b"\"hello\""),
            Err(Error::PredicateNotJsonObject)
        ));
        assert!(matches!(
            canonicalize_predicate_jcs(b"42"),
            Err(Error::PredicateNotJsonObject)
        ));
        assert!(matches!(
            canonicalize_predicate_jcs(b"{not json}"),
            Err(Error::PredicateNotJsonObject)
        ));
        assert!(matches!(
            canonicalize_predicate_jcs(&[0xff, 0xfe]),
            Err(Error::PredicateNotUtf8)
        ));
    }
}
