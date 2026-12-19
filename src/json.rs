//! JSON as upstream's Jackson `ObjectMapper`s read and write it.
//!
//! Objects keep insertion order (Jackson's `ObjectNode` is a `LinkedHashMap`; serde_json's `preserve_order`), numbers
//! keep their source text (`arbitrary_precision`) so big integers survive as Jackson's `BigIntegerNode` does, and the
//! writers reproduce Jackson's output byte for byte: [`to_pretty_string`] is `DefaultPrettyPrinter`
//! (`SerializationFeature.INDENT_OUTPUT`), [`to_compact_string`] the default compact form. Floating point numbers are
//! printed as Java's `Double.toString` prints them (`1.0E20`, `-0.0`), and control characters are escaped with
//! upper-case hex (`\u001F`), as Jackson does.

use serde_json::{Number, Value};

use crate::error::{CliError, Result};

/// `OutputUtil.MAPPER.readTree(text)`: strict JSON, trailing tokens rejected (`FAIL_ON_TRAILING_TOKENS`).
pub fn parse(text: &str) -> Result<Value> {
    serde_json::from_str(text).map_err(|e| CliError::runtime(e.to_string()).caused_by(e))
}

/// Jackson's `DefaultPrettyPrinter` output, with `\n` line ends and no trailing newline.
pub fn to_pretty_string(value: &Value) -> String {
    let mut out = String::new();
    write_value(&mut out, value, Some(0));
    out
}

/// Jackson's default compact output (`writeValueAsString` without `INDENT_OUTPUT`).
pub fn to_compact_string(value: &Value) -> String {
    let mut out = String::new();
    write_value(&mut out, value, None);
    out
}

/// `JsonNode.toString()` for a scalar, or compact JSON for a container: what `OutputUtil` prints for a CSV cell.
pub fn node_to_string(value: &Value) -> String {
    to_compact_string(value)
}

// `nesting` is `Some(objects deep)` when pretty printing. Jackson's pretty printer indents only objects: arrays are
// written inline (`[ a, b ]`) and do not add a level.
fn write_value(out: &mut String, value: &Value, nesting: Option<usize>) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => write_number(out, n),
        Value::String(s) => write_string(out, s),
        Value::Array(items) => match nesting {
            Some(level) => {
                if items.is_empty() {
                    out.push_str("[ ]");
                    return;
                }
                out.push_str("[ ");
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    write_value(out, item, Some(level));
                }
                out.push_str(" ]");
            }
            None => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_value(out, item, None);
                }
                out.push(']');
            }
        },
        Value::Object(map) => match nesting {
            Some(level) => {
                if map.is_empty() {
                    out.push_str("{ }");
                    return;
                }
                out.push('{');
                for (i, (key, item)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push('\n');
                    indent(out, level + 1);
                    write_string(out, key);
                    out.push_str(" : ");
                    write_value(out, item, Some(level + 1));
                }
                out.push('\n');
                indent(out, level);
                out.push('}');
            }
            None => {
                out.push('{');
                for (i, (key, item)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_string(out, key);
                    out.push(':');
                    write_value(out, item, None);
                }
                out.push('}');
            }
        },
    }
}

fn indent(out: &mut String, level: usize) {
    for _ in 0..level {
        out.push_str("  ");
    }
}

/// Jackson's string escaping: `"` and `\`, the short escapes for `\b \t \n \f \r`, `\u00XX` (upper-case hex) for the
/// other control characters; everything else, non-ASCII included, as is.
pub fn write_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0C}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_number(out: &mut String, n: &Number) {
    let text = n.to_string();
    if text.contains(['.', 'e', 'E']) {
        // Jackson reads a JSON fraction or exponent as a `double` (DoubleNode) and writes `Double.toString`.
        match text.parse::<f64>() {
            Ok(d) => out.push_str(&java_double_to_string(d)),
            Err(_) => out.push_str(&text),
        }
    } else if text == "-0" {
        // An integer: IntNode/LongNode/BigIntegerNode print their value; `-0` is the integer 0.
        out.push('0');
    } else {
        out.push_str(&text);
    }
}

/// Java's `Double.toString(d)` (JDK 19 and later: the shortest decimal that rounds to `d`): plain notation with at
/// least one fractional digit for `1e-3 <= |d| < 1e7`, otherwise `d.dddE<n>`.
pub fn java_double_to_string(d: f64) -> String {
    if d.is_nan() {
        return "NaN".into();
    }
    if d.is_infinite() {
        return if d > 0.0 { "Infinity".into() } else { "-Infinity".into() };
    }
    if d == 0.0 {
        return if d.is_sign_negative() { "-0.0".into() } else { "0.0".into() };
    }
    // Rust's `{:e}` prints the shortest round-tripping digits: `1.2345e6`, `1e20`, `-5e-324`.
    let sci = format!("{:e}", d.abs());
    let (mantissa, exp) = sci.split_once('e').expect("{:e} always has an exponent");
    let exp: i32 = exp.parse().expect("integer exponent");
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let mut out = String::new();
    if d < 0.0 {
        out.push('-');
    }
    let abs = d.abs();
    if (1e-3..1e7).contains(&abs) {
        if exp >= 0 {
            let int_len = exp as usize + 1;
            if digits.len() <= int_len {
                out.push_str(&digits);
                out.extend(std::iter::repeat_n('0', int_len - digits.len()));
                out.push_str(".0");
            } else {
                out.push_str(&digits[..int_len]);
                out.push('.');
                out.push_str(&digits[int_len..]);
            }
        } else {
            out.push_str("0.");
            out.extend(std::iter::repeat_n('0', (-exp - 1) as usize));
            out.push_str(&digits);
        }
    } else {
        out.push_str(&digits[..1]);
        out.push('.');
        if digits.len() > 1 {
            out.push_str(&digits[1..]);
        } else {
            out.push('0');
        }
        out.push('E');
        out.push_str(&exp.to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::java_double_to_string as j;

    // Expected values are Java 21's `Double.toString` (JDK 19+ algorithm), as documented in its Javadoc examples.
    #[test]
    fn java_double_formatting() {
        assert_eq!(j(1.5), "1.5");
        assert_eq!(j(1e20), "1.0E20");
        assert_eq!(j(-0.0), "-0.0");
        assert_eq!(j(100.0), "100.0");
        assert_eq!(j(1e7), "1.0E7");
        assert_eq!(j(9999999.0), "9999999.0");
        assert_eq!(j(0.001), "0.001");
        assert_eq!(j(0.0001), "1.0E-4");
        assert_eq!(j(1.0e-5), "1.0E-5");
        assert_eq!(j(123456.789), "123456.789");
        assert_eq!(j(2e-3), "0.002");
        assert_eq!(j(1.234e10), "1.234E10");
    }
}
