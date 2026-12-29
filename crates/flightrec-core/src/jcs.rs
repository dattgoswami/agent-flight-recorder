//! RFC 8785 — JSON Canonicalization Scheme (JCS).
//!
//! Every byte that gets hashed or signed in this format passes through this
//! module. The rules, per RFC 8785:
//!
//! * Object members sorted by the UTF-16 code units of their (unescaped) keys.
//!   Note this differs from UTF-8 byte order for keys containing supplementary
//!   plane characters — see `utf16_cmp`.
//! * Numbers serialized with ECMAScript's `Number::toString` algorithm
//!   (shortest round-trip form, fixed notation for exponents in (-7, 21)).
//! * Strings escaped minimally: `\b \t \n \f \r \" \\`, other C0 controls as
//!   lowercase `\u00xx`, everything else literal UTF-8 (including `/`).
//! * No insignificant whitespace.
//!
//! Strict profile: integers outside ±(2^53 − 1) and non-finite numbers are
//! rejected rather than silently degraded. Producers must carry big integers
//! as strings.

use serde_json::Value;
use std::cmp::Ordering;
use std::fmt::Write as _;

/// 2^53 − 1, the largest integer exactly representable in an IEEE 754 double.
pub const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Debug, thiserror::Error)]
pub enum JcsError {
    #[error("integer outside interoperable range ±(2^53-1): {0} — encode big integers as strings")]
    UnsafeInteger(String),
    #[error("non-finite number cannot be canonicalized")]
    NonFinite,
}

/// Canonicalize a JSON value to its unique RFC 8785 text.
pub fn canonicalize(value: &Value) -> Result<String, JcsError> {
    let mut out = String::new();
    write_value(value, &mut out)?;
    Ok(out)
}

/// Canonical UTF-8 bytes of a JSON value.
pub fn canonical_bytes(value: &Value) -> Result<Vec<u8>, JcsError> {
    Ok(canonicalize(value)?.into_bytes())
}

fn write_value(v: &Value, out: &mut String) -> Result<(), JcsError> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => write_number(n, out)?,
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| utf16_cmp(a, b));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_value(&map[k.as_str()], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// RFC 8785 §3.2.3: sort on the UTF-16 code unit sequence of the raw key.
/// For example U+1D306 (surrogate pair D834 DF06) sorts *before* U+FB33,
/// even though its UTF-8 encoding sorts after.
fn utf16_cmp(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '\u{0008}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{000C}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_number(n: &serde_json::Number, out: &mut String) -> Result<(), JcsError> {
    if let Some(u) = n.as_u64() {
        if u > MAX_SAFE_INTEGER {
            return Err(JcsError::UnsafeInteger(n.to_string()));
        }
        let _ = write!(out, "{u}");
        return Ok(());
    }
    if let Some(i) = n.as_i64() {
        if i < -(MAX_SAFE_INTEGER as i64) {
            return Err(JcsError::UnsafeInteger(n.to_string()));
        }
        let _ = write!(out, "{i}");
        return Ok(());
    }
    let f = n.as_f64().ok_or(JcsError::NonFinite)?;
    if !f.is_finite() {
        return Err(JcsError::NonFinite);
    }
    out.push_str(&es_number(f));
    Ok(())
}

/// Serialize a finite f64 exactly as ECMAScript `String(number)` would
/// (ECMA-262 Number::toString, radix 10). Built on ryu's shortest-round-trip
/// digits, re-laid-out per the ECMAScript notation rules.
pub fn es_number(f: f64) -> String {
    if f == 0.0 {
        return "0".to_string(); // covers -0.0: ECMAScript String(-0) == "0"
    }
    if f < 0.0 {
        return format!("-{}", es_number(-f));
    }
    let mut buf = ryu::Buffer::new();
    let printed = buf.format_finite(f);

    // ryu emits either "123.45" or "1.2345e17" style. Reduce to
    // (significant digits D, position n) where value = D × 10^(n − k), k = |D|.
    let (mantissa, exp10) = match printed.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i32>().expect("ryu exponent")),
        None => (printed, 0i32),
    };
    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((a, b)) => (a, b),
        None => (mantissa, ""),
    };
    let mut digits = String::with_capacity(int_part.len() + frac_part.len());
    digits.push_str(int_part);
    digits.push_str(frac_part);

    let stripped_lead = digits.trim_start_matches('0');
    let d_trimmed = stripped_lead.trim_end_matches('0');
    let trailing_zeros = (stripped_lead.len() - d_trimmed.len()) as i32;
    let k = d_trimmed.len() as i32;
    debug_assert!(k > 0, "zero handled above");
    // value = D × 10^(trailing_zeros + exp10 − |frac|)  ⇒  n = that + k
    let n = trailing_zeros + exp10 - frac_part.len() as i32 + k;

    format_es_digits(d_trimmed, k, n)
}

/// ECMA-262 §6.1.6.1.20 Number::toString steps 6–10 for positive finite x,
/// given shortest digits `d` (k digits) and decimal position `n`.
fn format_es_digits(d: &str, k: i32, n: i32) -> String {
    if k <= n && n <= 21 {
        let mut s = String::from(d);
        for _ in 0..(n - k) {
            s.push('0');
        }
        s
    } else if 0 < n && n <= 21 {
        format!("{}.{}", &d[..n as usize], &d[n as usize..])
    } else if -6 < n && n <= 0 {
        let mut s = String::from("0.");
        for _ in 0..(-n) {
            s.push('0');
        }
        s.push_str(d);
        s
    } else {
        let mant = if k == 1 {
            d.to_string()
        } else {
            format!("{}.{}", &d[..1], &d[1..])
        };
        let e = n - 1;
        if e >= 0 {
            format!("{mant}e+{e}")
        } else {
            format!("{mant}e-{}", -e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn canon(s: &str) -> String {
        let v: Value = serde_json::from_str(s).unwrap();
        canonicalize(&v).unwrap()
    }

    #[test]
    fn rfc8785_section_3_2_3_example() {
        // The RFC example input carries its control characters as JSON escape
        // sequences; built programmatically to keep raw controls out of source.
        let string_literal = "\\u20ac$\\u000F\\u000aA'\\u0042\\u0022\\u005c\\\\\\\"\\/";
        let input = format!(
            "{{\"numbers\": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001], \"string\": \"{string_literal}\", \"literals\": [null, true, false]}}"
        );
        let input: &str = &input;
        let expected = "{\"literals\":[null,true,false],\"numbers\":[333333333.3333333,1e+30,4.5,0.002,1e-27],\"string\":\"\u{20ac}$\\u000f\\nA'B\\\"\\\\\\\\\\\"/\"}";
        assert_eq!(canon(input), expected);
    }

    #[test]
    fn es_number_vectors() {
        let cases: &[(f64, &str)] = &[
            (0.0, "0"),
            (-0.0, "0"),
            (1.0, "1"),
            (-1.0, "-1"),
            (4.5, "4.5"),
            (0.002, "0.002"),
            (1e-27, "1e-27"),
            (1e21, "1e+21"),
            (1e20, "100000000000000000000"),
            (1e-6, "0.000001"),
            (1e-7, "1e-7"),
            (1.5e-7, "1.5e-7"),
            (333333333.33333329, "333333333.3333333"),
            (5e-324, "5e-324"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
            (9007199254740994.0, "9007199254740994"),
            (123000.0, "123000"),
            (3.141592653589793, "3.141592653589793"),
            (1e22, "1e+22"),
            (100.0, "100"),
            (10000000000000000.0, "10000000000000000"),
        ];
        for (f, want) in cases {
            assert_eq!(&es_number(*f), want, "for {f:?}");
        }
    }

    #[test]
    fn utf16_key_ordering() {
        // UTF-16 order: \r(0D) < "1"(31) < U+0080 < ö(F6) < €(20AC) < 😀(D83D DE00) < דּ(FB33)
        // In UTF-8 byte order דּ (EF AC B3) would sort before 😀 (F0 9F 98 80).
        let v = json!({
            "\u{20ac}": 5, "\r": 1, "\u{fb33}": 7, "1": 2,
            "\u{1F600}": 6, "\u{80}": 3, "\u{f6}": 4
        });
        let out = canonicalize(&v).unwrap();
        let expected = format!(
            "{{\"\\r\":1,\"1\":2,\"\u{80}\":3,\"\u{f6}\":4,\"\u{20ac}\":5,\"\u{1F600}\":6,\"\u{fb33}\":7}}"
        );
        assert_eq!(out, expected);
    }

    #[test]
    fn string_escapes() {
        let v = json!("a\u{8}\t\n\u{c}\r\"\\/\u{1f}\u{7f}\u{80}");
        assert_eq!(
            canonicalize(&v).unwrap(),
            "\"a\\b\\t\\n\\f\\r\\\"\\\\/\\u001f\u{7f}\u{80}\""
        );
    }

    #[test]
    fn rejects_unsafe_integers() {
        let v: Value = serde_json::from_str("9007199254740992").unwrap(); // 2^53
        assert!(canonicalize(&v).is_err());
        let v: Value = serde_json::from_str("-9007199254740992").unwrap();
        assert!(canonicalize(&v).is_err());
        let v: Value = serde_json::from_str("9007199254740991").unwrap(); // 2^53 - 1 ok
        assert_eq!(canonicalize(&v).unwrap(), "9007199254740991");
    }

    #[test]
    fn idempotent() {
        let inputs = [
            r#"{"b":[1.0,2.5e0,{"y":null,"x":"é"}],"a":true}"#,
            r#"{"nested":{"z":0.1,"a":[true,false,null,"😀"]}}"#,
        ];
        for s in inputs {
            let once = canon(s);
            let twice = canon(&once);
            assert_eq!(once, twice);
        }
    }

    #[test]
    fn empty_structures() {
        assert_eq!(canon("{}"), "{}");
        assert_eq!(canon("[]"), "[]");
        assert_eq!(canon(r#"{"a":{},"b":[]}"#), r#"{"a":{},"b":[]}"#);
    }
}
