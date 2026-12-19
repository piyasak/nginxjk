//! Tokenizer and block parser for nginx configuration text.
//!
//! The input is untrusted: size, token count and nesting depth are bounded, nothing is
//! read from disk (`include` is reported, not followed) and nothing is resolved.

use std::fmt;

/// Upper bounds applied to every parse.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_tokens: usize,
    pub max_depth: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_bytes: 1024 * 1024, max_tokens: 200_000, max_depth: 24 }
    }
}

/// One directive: `name arg1 arg2;` or `name args { ... }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directive {
    pub name: String,
    pub args: Vec<String>,
    pub line: u32,
    pub block: Option<Vec<Directive>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub line: u32,
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for ParseError {}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Word(String),
    Open,
    Close,
    Semi,
}

fn err(line: u32, message: impl Into<String>) -> ParseError {
    ParseError { line, message: message.into() }
}

fn tokenize(input: &str, limits: &Limits) -> Result<Vec<(Tok, u32)>, ParseError> {
    let mut out = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    let mut line: u32 = 1;
    let push = |out: &mut Vec<(Tok, u32)>, t: Tok, l: u32| -> Result<(), ParseError> {
        if out.len() >= limits.max_tokens {
            return Err(err(l, format!("more than {} tokens", limits.max_tokens)));
        }
        out.push((t, l));
        Ok(())
    };
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\n' => {
                line += 1;
                i += 1;
            }
            c if c.is_whitespace() => i += 1,
            '#' => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '{' => {
                push(&mut out, Tok::Open, line)?;
                i += 1;
            }
            '}' => {
                push(&mut out, Tok::Close, line)?;
                i += 1;
            }
            ';' => {
                push(&mut out, Tok::Semi, line)?;
                i += 1;
            }
            '"' | '\'' => {
                let quote = c;
                let start = line;
                let mut w = String::new();
                i += 1;
                loop {
                    if i >= chars.len() {
                        return Err(err(start, "unterminated quoted string"));
                    }
                    let ch = chars[i];
                    if ch == '\\' && i + 1 < chars.len() {
                        let next = chars[i + 1];
                        if next == quote || next == '\\' {
                            w.push(next);
                        } else {
                            w.push('\\');
                            w.push(next);
                        }
                        if next == '\n' {
                            line += 1;
                        }
                        i += 2;
                        continue;
                    }
                    if ch == quote {
                        i += 1;
                        break;
                    }
                    if ch == '\n' {
                        line += 1;
                    }
                    w.push(ch);
                    i += 1;
                }
                push(&mut out, Tok::Word(w), start)?;
            }
            _ => {
                let mut w = String::new();
                while i < chars.len() {
                    let ch = chars[i];
                    if ch.is_whitespace() || ch == ';' || ch == '{' || ch == '}' || ch == '"' || ch == '\'' {
                        // `${var}` keeps its braces as part of the word
                        if ch == '{' && w.ends_with('$') {
                            while i < chars.len() && chars[i] != '}' {
                                w.push(chars[i]);
                                i += 1;
                            }
                            if i < chars.len() {
                                w.push('}');
                                i += 1;
                            }
                            continue;
                        }
                        break;
                    }
                    if ch == '\\' && i + 1 < chars.len() {
                        w.push(ch);
                        w.push(chars[i + 1]);
                        i += 2;
                        continue;
                    }
                    w.push(ch);
                    i += 1;
                }
                push(&mut out, Tok::Word(w), line)?;
            }
        }
    }
    Ok(out)
}

/// Parse configuration text into a directive tree.
pub fn parse(input: &str, limits: &Limits) -> Result<Vec<Directive>, ParseError> {
    if input.len() > limits.max_bytes {
        return Err(err(1, format!("file is larger than {} bytes", limits.max_bytes)));
    }
    if input.contains('\0') {
        return Err(err(1, "file contains NUL bytes; upload a text nginx configuration"));
    }
    let toks = tokenize(input, limits)?;
    let mut pos = 0;
    let out = parse_block(&toks, &mut pos, 0, limits)?;
    if pos < toks.len() {
        return Err(err(toks[pos].1, "unexpected '}'"));
    }
    Ok(out)
}

fn parse_block(toks: &[(Tok, u32)], pos: &mut usize, depth: usize, limits: &Limits) -> Result<Vec<Directive>, ParseError> {
    let mut out = Vec::new();
    while *pos < toks.len() {
        let (tok, line) = &toks[*pos];
        match tok {
            Tok::Close => {
                if depth == 0 {
                    return Err(err(*line, "unexpected '}'"));
                }
                return Ok(out);
            }
            Tok::Semi => {
                // empty statement: tolerated by nginx
                *pos += 1;
            }
            Tok::Open => return Err(err(*line, "block without a directive name")),
            Tok::Word(name) => {
                let line = *line;
                let name = name.clone();
                *pos += 1;
                let mut args = Vec::new();
                loop {
                    let Some((t, l)) = toks.get(*pos) else {
                        return Err(err(line, format!("directive '{name}' is not terminated by ';' or '}}'")));
                    };
                    match t {
                        Tok::Word(w) => {
                            args.push(w.clone());
                            *pos += 1;
                        }
                        Tok::Semi => {
                            *pos += 1;
                            out.push(Directive { name, args, line, block: None });
                            break;
                        }
                        Tok::Open => {
                            if depth + 1 > limits.max_depth {
                                return Err(err(*l, format!("blocks nested deeper than {}", limits.max_depth)));
                            }
                            *pos += 1;
                            let inner = parse_block(toks, pos, depth + 1, limits)?;
                            match toks.get(*pos) {
                                Some((Tok::Close, _)) => *pos += 1,
                                _ => return Err(err(line, format!("block '{name}' is not closed"))),
                            }
                            out.push(Directive { name, args, line, block: Some(inner) });
                            break;
                        }
                        Tok::Close => return Err(err(*l, format!("directive '{name}' is missing ';'"))),
                    }
                }
            }
        }
    }
    if depth > 0 {
        let line = toks.last().map(|t| t.1).unwrap_or(1);
        return Err(err(line, "unexpected end of file: a block is not closed"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Result<Vec<Directive>, ParseError> {
        parse(s, &Limits::default())
    }

    #[test]
    fn parses_nested_blocks_comments_and_quotes() {
        let d = p("# top\nhttp {\n  server { listen 80; server_name \"a.example\" b.example; # c\n location /x { proxy_set_header Host $host; } }\n}\n").unwrap();
        assert_eq!(d.len(), 1);
        let server = &d[0].block.as_ref().unwrap()[0];
        assert_eq!(server.name, "server");
        assert_eq!(server.line, 3);
        let names = &server.block.as_ref().unwrap()[1];
        assert_eq!(names.args, vec!["a.example", "b.example"]);
        let loc = &server.block.as_ref().unwrap()[2];
        assert_eq!(loc.args, vec!["/x"]);
        assert_eq!(loc.line, 4);
    }

    #[test]
    fn keeps_variable_braces_in_words() {
        let d = p("return 301 https://${host}$request_uri;").unwrap();
        assert_eq!(d[0].args, vec!["301", "https://${host}$request_uri"]);
    }

    #[test]
    fn reports_line_of_errors() {
        assert_eq!(p("server {\n listen 80\n}").unwrap_err().line, 3);
        assert!(p("server { listen 80;").unwrap_err().message.contains("not closed"));
        assert!(p("}").unwrap_err().message.contains("unexpected"));
        assert!(p("a \"open").unwrap_err().message.contains("unterminated"));
    }

    #[test]
    fn enforces_limits_on_untrusted_input() {
        let deep = "a {".repeat(40) + &"}".repeat(40);
        assert!(p(&deep).unwrap_err().message.contains("nested"));
        let small = Limits { max_bytes: 10, ..Limits::default() };
        assert!(parse("server { listen 80; }", &small).is_err());
        let few = Limits { max_tokens: 3, ..Limits::default() };
        assert!(parse("a b c d;", &few).unwrap_err().message.contains("tokens"));
        assert!(p("a\0;").is_err());
    }
}
