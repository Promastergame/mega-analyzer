use crate::Stats;

#[derive(Debug, Clone)]
pub(crate) enum Kind {
    Ident(String),
    String(Vec<u8>),
    Punct(u8),
}

#[derive(Debug, Clone)]
pub(crate) struct Token {
    pub offset: usize,
    pub line: usize,
    pub kind: Kind,
}
impl Token {
    pub fn punct(&self, value: u8) -> bool {
        matches!(self.kind, Kind::Punct(x) if x == value)
    }
    fn ident(&self, value: &str) -> bool {
        matches!(&self.kind, Kind::Ident(x) if x == value)
    }
    fn string(&self) -> Option<&[u8]> {
        if let Kind::String(s) = &self.kind {
            Some(s)
        } else {
            None
        }
    }
}

pub(crate) struct Lexed {
    pub tokens: Vec<Token>,
    pub scanned: usize,
    pub stats: Stats,
    pub limitations: Vec<String>,
}

fn ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$' || b >= 128
}
fn ident_part(b: u8) -> bool {
    ident_start(b) || b.is_ascii_digit()
}

fn regex_position(tokens: &[Token]) -> bool {
    match tokens.last().map(|t| &t.kind) {
        None => true,
        Some(Kind::Punct(
            b'=' | b'(' | b'[' | b'{' | b':' | b',' | b';' | b'!' | b'&' | b'|' | b'?',
        )) => true,
        Some(Kind::Ident(s)) => matches!(s.as_str(), "return" | "throw" | "case" | "yield"),
        _ => false,
    }
}

pub(crate) fn lex(data: &[u8], max_tokens: usize) -> Lexed {
    let mut out = Lexed {
        tokens: vec![],
        scanned: 0,
        stats: Stats::default(),
        limitations: vec![],
    };
    out.stats.lines = 1;
    out.stats.max_line_bytes = data
        .split(|b| *b == b'\n')
        .map(<[u8]>::len)
        .max()
        .unwrap_or(0);
    out.stats.lines += data.iter().filter(|b| **b == b'\n').count();
    let mut i = 0;
    let mut line = 1;
    while i < data.len() {
        if out.tokens.len() >= max_tokens {
            out.limitations.push("token_limit".into());
            break;
        }
        let b = data[i];
        if b.is_ascii_whitespace() {
            if b == b'\n' {
                line += 1;
            }
            i += 1;
            continue;
        }
        if b == b'/' && matches!(data.get(i + 1), Some(b'/' | b'*')) {
            let start = i;
            let block = data[i + 1] == b'*';
            i += 2;
            let mut closed = !block;
            while i < data.len() {
                if block && data[i] == b'*' && data.get(i + 1) == Some(&b'/') {
                    i += 2;
                    closed = true;
                    break;
                }
                if !block && data[i] == b'\n' {
                    break;
                }
                if data[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            out.stats.comment_bytes += i - start;
            if !closed {
                out.limitations.push("unterminated_comment".into());
            }
            continue;
        }
        let start = i;
        let start_line = line;
        let kind = if b == b'/' && regex_position(&out.tokens) {
            // Quoted text and comment-looking bytes inside regex literals are
            // not script string literals or calls. Track escaped characters and
            // character classes so /["/]/ cannot desynchronize the lexer.
            i += 1;
            let mut in_class = false;
            let mut closed = false;
            while i < data.len() {
                match data[i] {
                    b'\\' => {
                        i = (i + 2).min(data.len());
                    }
                    b'[' => {
                        in_class = true;
                        i += 1;
                    }
                    b']' => {
                        in_class = false;
                        i += 1;
                    }
                    b'/' if !in_class => {
                        i += 1;
                        closed = true;
                        break;
                    }
                    b'\n' | b'\r' => break,
                    _ => i += 1,
                }
            }
            while i < data.len() && data[i].is_ascii_alphabetic() {
                i += 1;
            }
            if !closed {
                out.limitations.push("unterminated_regex".into());
            }
            Kind::Punct(0)
        } else if b == b'\'' || b == b'"' || b == b'`' {
            i += 1;
            let mut value = Vec::new();
            let mut closed = false;
            let mut valid = true;
            while i < data.len() {
                let c = data[i];
                i += 1;
                if c == b {
                    closed = true;
                    break;
                }
                if c == b'\n' {
                    line += 1;
                    if b != b'`' {
                        valid = false;
                    }
                }
                if b == b'`' && c == b'$' && data.get(i) == Some(&b'{') {
                    valid = false;
                }
                if c != b'\\' {
                    value.push(c);
                    continue;
                }
                let Some(&escaped) = data.get(i) else {
                    break;
                };
                i += 1;
                match escaped {
                    b'n' => value.push(b'\n'),
                    b'r' => value.push(b'\r'),
                    b't' => value.push(b'\t'),
                    b'b' => value.push(8),
                    b'f' => value.push(12),
                    b'v' => value.push(11),
                    b'\n' => {
                        line += 1;
                    }
                    b'\r' => {
                        if data.get(i) == Some(&b'\n') {
                            i += 1;
                        }
                        line += 1;
                    }
                    b'x' | b'u' => {
                        let count = if escaped == b'x' { 2 } else { 4 };
                        if let Some(hex) = data.get(i..i + count) {
                            let parsed = std::str::from_utf8(hex)
                                .ok()
                                .and_then(|s| u32::from_str_radix(s, 16).ok());
                            if let Some(code) = parsed {
                                i += count;
                                if let Some(ch) = char::from_u32(code) {
                                    let mut buf = [0; 4];
                                    value.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                                } else {
                                    valid = false;
                                }
                            } else {
                                valid = false;
                            }
                        } else {
                            valid = false;
                        }
                    }
                    b'0' if !data.get(i).is_some_and(u8::is_ascii_digit) => value.push(0),
                    b'1'..=b'9' => {
                        valid = false;
                        value.push(escaped);
                    }
                    other => value.push(other),
                }
            }
            out.stats.longest_literal_bytes = out.stats.longest_literal_bytes.max(value.len());
            if !closed {
                out.limitations.push("unterminated_string".into());
                valid = false;
            }
            if !valid {
                out.limitations
                    .push("unsupported_or_malformed_string".into());
                Kind::Punct(0)
            } else {
                Kind::String(value)
            }
        } else if ident_start(b) {
            i += 1;
            while i < data.len() && ident_part(data[i]) {
                i += 1;
            }
            let name = String::from_utf8_lossy(&data[start..i]).into_owned();
            if name.starts_with("junkFunc_") || name.starts_with("arr_") || name.starts_with("obj_")
            {
                out.stats.junk_identifiers += 1;
            }
            Kind::Ident(name)
        } else {
            i += 1;
            Kind::Punct(b)
        };
        out.tokens.push(Token {
            offset: start,
            line: start_line,
            kind,
        });
    }
    out.scanned = i;
    out
}

fn method<'a>(tokens: &'a [Token], start: usize, name: &str) -> Option<(&'a [u8], usize)> {
    if !tokens.get(start)?.punct(b'.')
        || !tokens.get(start + 1)?.ident(name)
        || !tokens.get(start + 2)?.punct(b'(')
    {
        return None;
    }
    let string = tokens.get(start + 3)?.string()?;
    if !tokens.get(start + 4)?.punct(b')') {
        return None;
    }
    Some((string, start + 5))
}

/// Fold only adjacent literal method chains. Never follows names or executes JS.
pub(crate) fn fold(tokens: &[Token], index: usize, raw: &[u8]) -> (Vec<u8>, Vec<String>) {
    let mut value = raw.to_vec();
    let mut transforms = Vec::new();
    let mut position = index + 1;
    for _ in 0..8 {
        let Some((separator, after_split)) = method(tokens, position, "split") else {
            break;
        };
        let reverse = tokens.get(after_split).is_some_and(|t| t.punct(b'.'))
            && tokens
                .get(after_split + 1)
                .is_some_and(|t| t.ident("reverse"))
            && tokens.get(after_split + 2).is_some_and(|t| t.punct(b'('))
            && tokens.get(after_split + 3).is_some_and(|t| t.punct(b')'));
        let join_start = after_split + if reverse { 4 } else { 0 };
        let Some((join, end)) = method(tokens, join_start, "join") else {
            break;
        };
        if !join.is_empty() {
            break;
        }
        if reverse {
            // JS split("") reverses UTF-16 code units. Restrict this byte fast
            // path to ASCII, where the semantics are identical.
            if !separator.is_empty() || !value.is_ascii() {
                break;
            }
            value.reverse();
            transforms.push("literal.split_empty.reverse.join_empty".into());
        } else {
            if separator.is_empty() {
                break;
            }
            let (Ok(text), Ok(separator_text)) =
                (std::str::from_utf8(&value), std::str::from_utf8(separator))
            else {
                break;
            };
            // Rust's string search avoids a quadratic byte-prefix loop on a
            // long repetitive source literal and almost-matching separator.
            value = text.replace(separator_text, "").into_bytes();
            if separator.len() <= 32 {
                transforms.push(format!("literal.split({separator_text}).join_empty"));
            } else {
                transforms.push(format!(
                    "literal.split(separator_bytes={}).join_empty",
                    separator.len()
                ));
            }
        }
        position = end;
    }
    (value, transforms)
}
