//! YAML as the `yaml` package reads it with `{ schema: "core", uniqueKeys: true, maxAliasCount: 0 }`: YAML 1.2 scalars, dates
//! stay strings, a repeated key or an alias is an error, and `<<` is a key like any other.
//!
//! `serde_yaml` takes repeated keys and aliases and reads `012` as text, and gives no way to see any of it. So this module
//! works on the events of libyaml, which `serde_yaml` uses itself. libyaml reads YAML 1.1; what differs in 1.2 and matters
//! for text is handled here: U+0085, U+2028 and U+2029 end no line, and `"\ud83d\ude00"` is one character.
use crate::{js, util::Object};
use serde_json::Value;
use std::{borrow::Cow, collections::HashMap, ffi::CStr, mem::MaybeUninit, sync::LazyLock};
use unsafe_libyaml as unsafe_yaml;

/// Non-finite YAML 1.2 numeric scalars (`.nan`, `±.inf`, overflowing floats). JSON represents these as `null`,
/// but schema validation must reject them as non-finite numbers rather than treating optional fields as absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonFinite {
    Nan,
    Inf,
}

/// Deeper documents are refused, to bound the stack.
const MAX_DEPTH: usize = 1_000;

enum Event {
    Start,
    End,
    DocumentStart,
    Alias,
    Scalar { text: String, style: Style, tag: Option<String> },
    Sequence,
    SequenceEnd,
    Mapping,
    MappingEnd,
    Other,
}

#[derive(Clone, Copy, PartialEq)]
enum Style {
    Plain,
    Single,
    Double,
    /// `|` or `>`.
    Block,
}

/// Where an event is in the text.
struct Place {
    /// From 1.
    line: u64,
    column: u64,
    /// Lines from 0, for the text between its start and its end.
    lines: std::ops::Range<usize>,
    /// Block mappings and sequences: what is inside must be indented further than this.
    block: bool,
    /// A node whose first line or continuation lines libyaml takes at any indentation.
    loose: bool,
    anchor: bool,
}

/// A libyaml parser over `text`, which it borrows.
struct Parser<'a> {
    sys: Box<MaybeUninit<unsafe_yaml::yaml_parser_t>>,
    text: &'a str,
    lines: Vec<&'a str>,
    /// Replaced characters and what they stand for, see `Disguise`.
    disguise: &'a Disguise,
    /// Field paths whose YAML scalar resolved to `.nan`, `±.inf`, or an overflowing float.
    nonfinite: HashMap<String, NonFinite>,
}

impl Drop for Parser<'_> {
    fn drop(&mut self) {
        // SAFETY: `new` initialised it.
        unsafe { unsafe_yaml::yaml_parser_delete(self.sys.as_mut_ptr()) }
    }
}

/// SAFETY: `p` is null or a NUL-terminated string of libyaml.
unsafe fn owned(p: *const u8) -> Option<String> {
    if p.is_null() { None } else { Some(unsafe { CStr::from_ptr(p.cast()) }.to_string_lossy().into_owned()) }
}

impl<'a> Parser<'a> {
    fn new(text: &'a str, disguise: &'a Disguise) -> Result<Parser<'a>, String> {
        let mut parser = Box::new(MaybeUninit::uninit());
        // SAFETY: libyaml initialises the parser here, and the text outlives it. The box keeps its address.
        unsafe {
            if unsafe_yaml::yaml_parser_initialize(parser.as_mut_ptr()).fail {
                return Err("out of memory".into());
            }
            unsafe_yaml::yaml_parser_set_encoding(parser.as_mut_ptr(), unsafe_yaml::YAML_UTF8_ENCODING);
            unsafe_yaml::yaml_parser_set_input_string(parser.as_mut_ptr(), text.as_ptr(), text.len() as u64);
        }
        Ok(Parser { sys: parser, text, lines: text.split('\n').collect(), disguise, nonfinite: HashMap::new() })
    }

    fn next(&mut self) -> Result<(Event, Place), String> {
        let mut event = MaybeUninit::<unsafe_yaml::yaml_event_t>::uninit();
        // SAFETY: the parser is initialised. After a success the event is too, the part of its data named by its type is
        // the one in use, and its strings live until `yaml_event_delete`.
        unsafe {
            if unsafe_yaml::yaml_parser_parse(self.sys.as_mut_ptr(), event.as_mut_ptr()).fail {
                let why = serde_yaml::from_str::<serde::de::IgnoredAny>(self.text).err();
                return Err(why.map_or_else(|| "unreadable".into(), |e| e.to_string()));
            }
            let e = event.assume_init_ref();
            let anchor = match e.type_ {
                unsafe_yaml::YAML_SCALAR_EVENT => e.data.scalar.anchor,
                unsafe_yaml::YAML_SEQUENCE_START_EVENT => e.data.sequence_start.anchor,
                unsafe_yaml::YAML_MAPPING_START_EVENT => e.data.mapping_start.anchor,
                _ => std::ptr::null_mut(),
            };
            let out = match e.type_ {
                unsafe_yaml::YAML_STREAM_START_EVENT => Event::Start,
                unsafe_yaml::YAML_STREAM_END_EVENT => Event::End,
                unsafe_yaml::YAML_DOCUMENT_START_EVENT => Event::DocumentStart,
                unsafe_yaml::YAML_ALIAS_EVENT => Event::Alias,
                unsafe_yaml::YAML_SCALAR_EVENT => {
                    let s = &e.data.scalar;
                    let text = String::from_utf8_lossy(std::slice::from_raw_parts(s.value, s.length as usize)).into_owned();
                    let style = match s.style { unsafe_yaml::YAML_PLAIN_SCALAR_STYLE => Style::Plain, unsafe_yaml::YAML_DOUBLE_QUOTED_SCALAR_STYLE => Style::Double, unsafe_yaml::YAML_SINGLE_QUOTED_SCALAR_STYLE => Style::Single, _ => Style::Block };
                    Event::Scalar { text: self.disguise.remove(text, style), style, tag: owned(s.tag) }
                }
                unsafe_yaml::YAML_SEQUENCE_START_EVENT => Event::Sequence,
                unsafe_yaml::YAML_SEQUENCE_END_EVENT => Event::SequenceEnd,
                unsafe_yaml::YAML_MAPPING_START_EVENT => Event::Mapping,
                unsafe_yaml::YAML_MAPPING_END_EVENT => Event::MappingEnd,
                _ => Event::Other,
            };
            let (start, end) = (e.start_mark, e.end_mark);
            let block = match e.type_ {
                unsafe_yaml::YAML_SEQUENCE_START_EVENT => e.data.sequence_start.style == unsafe_yaml::YAML_BLOCK_SEQUENCE_STYLE,
                unsafe_yaml::YAML_MAPPING_START_EVENT => e.data.mapping_start.style == unsafe_yaml::YAML_BLOCK_MAPPING_STYLE,
                _ => false,
            };
            let loose = match e.type_ {
                unsafe_yaml::YAML_SCALAR_EVENT => e.data.scalar.style != unsafe_yaml::YAML_PLAIN_SCALAR_STYLE,
                unsafe_yaml::YAML_SEQUENCE_START_EVENT | unsafe_yaml::YAML_MAPPING_START_EVENT => !block,
                _ => false,
            };
            unsafe_yaml::yaml_event_delete(event.as_mut_ptr());
            Ok((out, Place { line: start.line + 1, column: start.column, lines: start.line as usize..end.line as usize, block, loose, anchor: !anchor.is_null() }))
        }
    }

    /// The line of a place and a mark below it, as the `yaml` package shows them (`prettifyError`).
    fn source(&self, at: &Place) -> String {
        let line_at = |n: u64| self.disguise.remove(self.lines.get(n as usize - 1).copied().unwrap_or("").to_owned(), Style::Plain);
        let (mut line, mut column) = (line_at(at.line), at.column as usize);
        // At most 80 characters, the place near the middle.
        if column >= 60 && js::len(&line) > 80 {
            let from = (column - 39).min(js::len(&line) - 79);
            line = format!("…{}", js::slice(&line, from, usize::MAX));
            column -= from - 1;
        }
        if js::len(&line) > 80 {
            line = format!("{}…", js::slice(&line, 0, 79));
        }
        if at.line > 1 && js::slice(&line, 0, column).bytes().all(|b| b == b' ') {
            let before = line_at(at.line - 1);
            // With its line end.
            let before = if js::len(&before) >= 80 { format!("{}…", js::slice(&before, 0, 79)) } else { before };
            line = format!("{before}\n{line}");
        }
        format!("{line}\n{}^", " ".repeat(column))
    }

    /// `indent`: the column of the block collection that holds the node, which every line of the node must be right of.
    fn value(&mut self, event: Event, place: &Place, indent: Option<u64>, depth: usize, field: &str) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err("nested too deeply".into());
        }
        if let Some(indent) = indent.filter(|_| place.loose) {
            let short = |l: &&str| (l.len() - l.trim_start_matches(' ').len()) as u64 <= indent && !js::trim(l).is_empty();
            let block_scalar = matches!(event, Event::Scalar { style: Style::Block, .. });
            let more = if block_scalar { None } else { self.lines.get(place.lines.start + 1..=place.lines.end) };
            if place.column <= indent || more.is_some_and(|l| l.iter().any(short)) {
                return Err(format!("All lines of a value must be indented further than its key at line {}", place.line));
            }
        }
        let indent = if place.block { Some(place.column) } else { None };
        match event {
            Event::Scalar { text, style, tag } => {
                let (v, nf) = scalar(text, style == Style::Plain, tag.as_deref());
                if let Some(nf) = nf {
                    self.nonfinite.insert(field.to_owned(), nf);
                }
                Ok(v)
            }
            Event::Alias => Err("Alias resolution is disabled".into()),
            Event::Sequence => {
                let mut out = vec![];
                loop {
                    match self.next()? {
                        (Event::SequenceEnd, _) => return Ok(Value::Array(out)),
                        (e, at) => {
                            let child = format!("{field}[{}]", out.len());
                            out.push(self.value(e, &at, indent, depth + 1, &child)?);
                        }
                    }
                }
            }
            Event::Mapping => {
                let (mut out, mut keys): (Object, Vec<Value>) = Default::default();
                loop {
                    let (event, at) = self.next()?;
                    if matches!(event, Event::MappingEnd) {
                        return Ok(Value::Object(out));
                    }
                    if at.anchor && matches!(&event, Event::Scalar { text, style: Style::Plain, .. } if text.is_empty()) {
                        return Err(format!("Anchor ending in : is ambiguous at line {}", at.line));
                    }
                    let key = self.value(event, &at, None, depth + 1, "")?;
                    let name = match &key {
                        Value::Null => String::new(),
                        Value::Array(_) | Value::Object(_) => return Err(format!("a list or mapping is a key at line {}", at.line)),
                        k => js::text_of(Some(k)).into_owned(),
                    };
                    // `1` and `"1"` are two keys of one name: no error, and the later value counts.
                    if out.contains_key(&name) && keys.contains(&key) {
                        return Err(format!("Map keys must be unique at line {}, column {}:\n\n{}\n", at.line, at.column + 1, self.source(&at)));
                    }
                    keys.push(key);
                    let child = if field.is_empty() { name.clone() } else { format!("{field}.{name}") };
                    let (event, at) = self.next()?;
                    let value = self.value(event, &at, indent, depth + 1, &child)?;
                    out.insert(name, value);
                }
            }
            _ => Err("unexpected end".into()),
        }
    }
}

/// What libyaml would misread, replaced before it reads the text and put back in the scalars.
#[derive(Default)]
struct Disguise {
    /// A private-use character that the text does not have, for each line end of YAML 1.1 that it does have.
    breaks: Vec<(char, char)>,
}

/// Rewrites surrogate pairs and lone surrogate escapes only inside double-quoted YAML scalars, leaving single-quoted,
/// plain, and block scalars untouched so literal `\u...` / `\U...` sequences are never corrupted.
fn rewrite_double_quoted_escapes(text: &str, pair: &regex::Regex) -> String {
    let rewrite = |chunk: &str| {
        pair.replace_all(chunk, |m: &regex::Captures| {
            let code = |s: &str| u32::from_str_radix(s, 16).unwrap();
            let whole = match (m.get(1), m.get(3), m.get(4)) {
                (Some(high), ..) => 0x10000 + ((code(high.as_str()) & 0x3ff) << 10) + (code(&m[2]) & 0x3ff),
                (_, Some(half), _) => {
                    let f = if m[0][..m[0].len() - 3].ends_with('d') { 'f' } else { 'F' };
                    return format!("\\U0010{f}{}", half.as_str());
                }
                (.., Some(real)) => code(real.as_str()),
                _ => return m[0].to_owned(),
            };
            let whole = char::from_u32(whole).expect("a character");
            js::from_utf8(whole.to_string().as_bytes()).chars().map(|c| format!("\\U{:08X}", u32::from(c))).collect()
        }).into_owned()
    };
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut line_start = true;
    let mut line_indent = 0usize;
    let mut block_indent: Option<usize> = None;
    let is_delim = |idx: usize| idx == 0 || matches!(b[idx - 1], b' ' | b'\t' | b'\n' | b'\r' | b':' | b',' | b'[' | b'{' | b'-' | b'?');
    while i < b.len() {
        if line_start {
            line_start = false;
            let mut ind = i;
            while ind < b.len() && b[ind] == b' ' {
                ind += 1;
            }
            line_indent = ind - i;
            if let Some(bi) = block_indent {
                let empty = ind == b.len() || b[ind] == b'\n' || b[ind] == b'\r';
                if empty || line_indent > bi {
                    let mut end = ind;
                    while end < b.len() && b[end] != b'\n' {
                        end += 1;
                    }
                    if end < b.len() {
                        end += 1;
                    }
                    out.push_str(&text[i..end]);
                    i = end;
                    line_start = true;
                    continue;
                }
                block_indent = None;
            }
        }
        match b[i] {
            b'\n' => {
                out.push('\n');
                i += 1;
                line_start = true;
            }
            b'#' if i == 0 || matches!(b[i - 1], b' ' | b'\t' | b'\n' | b'\r') => {
                let start = i;
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                out.push_str(&text[start..i]);
            }
            b'\'' if is_delim(i) => {
                let start = i;
                i += 1;
                while i < b.len() {
                    if b[i] == b'\'' {
                        i += 1;
                        if i < b.len() && b[i] == b'\'' {
                            i += 1;
                            continue;
                        }
                        break;
                    }
                    i += 1;
                }
                out.push_str(&text[start..i]);
            }
            b'"' if is_delim(i) => {
                let start = i;
                i += 1;
                while i < b.len() {
                    match b[i] {
                        b'\\' if i + 1 < b.len() => i += 2,
                        b'"' => {
                            i += 1;
                            break;
                        }
                        _ => i += 1,
                    }
                }
                out.push_str(&rewrite(&text[start..i]));
            }
            b'|' | b'>' if is_delim(i) => {
                let start = i;
                let mut j = i + 1;
                while j < b.len() && matches!(b[j], b'+' | b'-' | b'0'..=b'9' | b' ' | b'\t') {
                    j += 1;
                }
                let is_block = j == b.len() || b[j] == b'\n' || b[j] == b'\r' || (b[j] == b'#' && matches!(b[j - 1], b' ' | b'\t'));
                if is_block {
                    while j < b.len() && b[j] != b'\n' {
                        j += 1;
                    }
                    out.push_str(&text[start..j]);
                    i = j;
                    block_indent = Some(line_indent);
                } else {
                    out.push(b[i] as char);
                    i += 1;
                }
            }
            _ => {
                let ch = text[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    out
}

impl Disguise {
    fn new(text: &str) -> (Cow<'_, str>, Disguise) {
        static PAIR: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(concat!(
            r"\\\\", // An escaped backslash, so that what follows is no escape.
            r"|\\u([dD][89abAB][0-9a-fA-F]{2})\\u([dD][c-fC-F][0-9a-fA-F]{2})",
            r"|\\(?:u|U0000)[dD]([89a-fA-F][0-9a-fA-F]{2})",
            r"|\\U(0010[fF][89a-fA-F][0-9a-fA-F]{2})",
        )).unwrap());
        let (mut text, mut d) = (Cow::Borrowed(text), Disguise::default());
        let mut free = '\u{e000}'..='\u{f8ff}';
        for c in ['\u{85}', '\u{2028}', '\u{2029}'] {
            if text.contains(c) && let Some(stand_in) = free.find(|f| !text.contains(*f)) {
                text = Cow::Owned(text.replace(c, &stand_in.to_string()));
                d.breaks.push((stand_in, c));
            }
        }
        if (text.contains("\\u") || text.contains("\\U")) && text.contains('"') && PAIR.is_match(&text) {
            text = Cow::Owned(rewrite_double_quoted_escapes(&text, &PAIR));
        }
        (text, d)
    }
    fn remove(&self, mut s: String, _style: Style) -> String {
        for (stand_in, c) in self.breaks.iter().filter(|b| s.contains(b.0)).collect::<Vec<_>>() {
            s = s.replace(*stand_in, &c.to_string());
        }
        s
    }
}

/// The value of a scalar: YAML 1.2 core schema, plus a non-finite tag when `.nan`, `±.inf`, or an overflowing float was parsed.
fn scalar(text: String, plain: bool, tag: Option<&str>) -> (Value, Option<NonFinite>) {
    if !plain && tag.is_none() {
        return (text.into(), None);
    }
    match tag {
        None => resolve(&text).unwrap_or_else(|| (text.into(), None)),
        // `!!int 5` and the like take the value when it has the type that the tag names; anything else stays text.
        Some(tag) => match (tag.strip_prefix("tag:yaml.org,2002:"), resolve(&text)) {
            (Some("null"), Some((v @ Value::Null, None))) | (Some("bool"), Some((v @ Value::Bool(_), None))) => (v, None),
            (Some("int"), Some((v @ Value::Number(_), None))) => (v, None),
            (Some("float"), Some((v @ Value::Number(_), None))) => (v, None),
            (Some("float"), Some((Value::Null, Some(nf)))) => (Value::Null, Some(nf)),
            _ => (text.into(), None),
        },
    }
}

fn resolve(text: &str) -> Option<(Value, Option<NonFinite>)> {
    static FLOAT: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?$").unwrap());
    match text {
        "" | "~" | "null" | "Null" | "NULL" => return Some((Value::Null, None)),
        "true" | "True" | "TRUE" => return Some((true.into(), None)),
        "false" | "False" | "FALSE" => return Some((false.into(), None)),
        // An infinity or NaN, which JSON writes as null.
        ".nan" | ".NaN" | ".NAN" => return Some((Value::Null, Some(NonFinite::Nan))),
        _ => {}
    }
    if !text.as_bytes()[0].is_ascii_digit() && !matches!(text.as_bytes()[0], b'-' | b'+' | b'.') {
        return None;
    }
    if matches!(text.trim_start_matches(['-', '+']), ".inf" | ".Inf" | ".INF") && text.len() <= 5 {
        return Some((Value::Null, Some(NonFinite::Inf)));
    }
    let digits = |prefix: &str, radix: u32| {
        let d = text.strip_prefix(prefix).filter(|d| !d.is_empty() && d.chars().all(|c| c.is_digit(radix)))?;
        let n = d.chars().fold(0.0, |n, c| n * f64::from(radix) + f64::from(c.to_digit(radix).unwrap()));
        Some(if n.is_finite() { (js::num(n), None) } else { (Value::Null, Some(NonFinite::Inf)) })
    };
    digits("0x", 16).or_else(|| digits("0o", 8)).or_else(|| {
        FLOAT.is_match(text).then(|| {
            let n = js::to_number(text);
            if n.is_finite() { (js::num(n), None) } else { (Value::Null, Some(NonFinite::Inf)) }
        })
    })
}

/// The one document of `text`, with JavaScript's numbers, key order, and a map of non-finite numeric scalar paths.
pub fn parse_with_nonfinite(text: &str) -> Result<(Value, HashMap<String, NonFinite>), String> {
    let (text, disguise) = Disguise::new(text);
    let mut p = Parser::new(&text, &disguise)?;
    let mut out = None;
    loop {
        match p.next()?.0 {
            Event::Start | Event::Other => {}
            Event::DocumentStart if out.is_some() => return Err("Source contains multiple documents; please use YAML.parseAllDocuments()".into()),
            Event::DocumentStart => {
                let (event, at) = p.next()?;
                out = Some(p.value(event, &at, None, 0, "")?);
            }
            _ => break,
        }
    }
    let mut v = out.unwrap_or(Value::Null);
    js::normalise(&mut v);
    Ok((v, std::mem::take(&mut p.nonfinite)))
}

/// The one document of `text`, with JavaScript's numbers and key order. The error says what is wrong, and where when it can.
pub fn parse(text: &str) -> Result<Value, String> {
    parse_with_nonfinite(text).map(|(v, _)| v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values() {
        let one = |s: &str| js::stringify(&parse(&format!("k: {s}")).unwrap()["k"]);
        for (text, json) in [
            ("~", "null"), ("", "null"), ("TRUE", "true"), ("yes", "\"yes\""), ("012", "12"), ("+12", "12"), ("-0", "0"), ("1.", "1"), (".5", "0.5"), ("1E+3", "1000"), ("0x1F", "31"), ("0o17", "15"),
            ("0b11", "\"0b11\""), ("1_000", "\"1_000\""), (".inf", "null"), ("2026-12-15", "\"2026-12-15\""), ("298-309", "\"298-309\""), ("12:30", "\"12:30\""), ("\"1\"", "\"1\""), ("!!str 5", "\"5\""),
            ("[a b, \"c\", 1]", "[\"a b\",\"c\",1]"), ("{b: 1, 2: x, a: ~}", "{\"2\":\"x\",\"b\":1,\"a\":null}"), ("12345678901234567890", "12345678901234567000"), ("a #b", "\"a\""), ("<<", "\"<<\""),
        ] {
            assert_eq!(one(text), json, "{text}");
        }
        assert_eq!(js::stringify(&parse("1: a\n\"1\": b\n<<: c").unwrap()), r#"{"1":"b","<<":"c"}"#);
        assert_eq!((one(r#""\uD83D\ude00""#), one(r#"'\ud83d\ude00'"#), one("\"a\u{2028} b\"")), ("\"😀\"".into(), r#""\\ud83d\\ude00""#.into(), "\"a\u{2028} b\"".into()));
        assert_eq!(parse("# nothing"), Ok(Value::Null));
        // Halves of characters, from Bun 1.4.5.
        for (text, json) in [
            (r#""x\\ud83d""#, r#""x\\ud83d""#), (r#""x\\\ud83d y""#, r#""x\\\ud83d y""#), (r#""\\ud83d\ude00""#, r#""\\ud83d\ude00""#), (r"\ud83d \uD83D", r#""\\ud83d \\uD83D""#),
            (r#""\ude00\ud83d""#, r#""\ude00\ud83d""#), (r#""\U0000d83d""#, r#""\ud83d""#), (r#"["\ud83d", "\uD83D\uD83D\uDE00", &x "\udc00", '\udbff\udfff']"#, r#"["\ud83d","\ud83d😀","\udc00","\\udbff\\udfff"]"#),
        ] {
            assert_eq!(one(text), json, "{text}");
        }
        for text in [r#""\udbff\udfff""#, r#""\U0010ffff""#, &js::from_utf8("\u{10ffff}".as_bytes())] {
            assert_eq!(js::to_utf8(&one(text)), "\"\u{10ffff}\"", "{text}");
        }
    }

    #[test]
    fn refusals() {
        for text in ["a: 1\nb: 2\na: 3", "a: &x 1\nb: *x", "a: 1\n---\nb: 2", "a: [1", "a: b: c", "? [a]\n: b", "a: {b: 1, b: 2}", "a: @b", "a: \"b\nc\"", "&a: 1"] {
            assert!(parse(text).is_err(), "{text}");
        }
        assert!(parse(&"[".repeat(100_000)).is_err());
        assert_eq!(parse("a:\n  b: 1\n  b: 2").unwrap_err(), "Map keys must be unique at line 3, column 3:\n\n  b: 1\n  b: 2\n  ^\n");
        let long = "x".repeat(90);
        assert_eq!(parse(&format!("{{a: {long}, a: 1}}")).unwrap_err(), format!("Map keys must be unique at line 1, column 97:\n\n…{}, a: 1}}\n{}^\n", "x".repeat(72), " ".repeat(75)));
    }

    #[test]
    fn nonfinite_and_single_quoted_surrogates() {
        let doc = "a: \"\\uD83D\\uDE00\"\nb: '\\ud83d\\ude00'\nc: '\\U0001F600'\n";
        let v = parse(doc).unwrap();
        assert_eq!(v["a"], "😀");
        assert_eq!(v["b"], r"\ud83d\ude00");
        assert_eq!(v["c"], r"\U0001F600");
        let (v, nf) = parse_with_nonfinite("review_round: .inf\nnarrower_claim: .nan\nfinder_confidence: -.inf\n").unwrap();
        assert_eq!(v["review_round"], Value::Null);
        assert_eq!(nf.get("review_round"), Some(&NonFinite::Inf));
        assert_eq!(nf.get("narrower_claim"), Some(&NonFinite::Nan));
        assert_eq!(nf.get("finder_confidence"), Some(&NonFinite::Inf));
        let issues = crate::checker::schema::validate_record_with_nonfinite("review", "reviews/REV-000001.md", v.as_object().unwrap(), &nf);
        assert!(issues.iter().any(|i| i.rule == "schema.type" && i.message.contains("review_round")), "{issues:?}");
        assert!(issues.iter().any(|i| i.rule == "schema.type" && i.message.contains("narrower_claim")), "{issues:?}");
        let f_issues = crate::checker::schema::validate_record_with_nonfinite("finding", "findings/FND-000001/FND-000001.md", v.as_object().unwrap(), &nf);
        assert!(f_issues.iter().any(|i| i.rule == "schema.range" && i.message.contains("finder_confidence")), "{f_issues:?}");
    }
}
