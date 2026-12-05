//! Localization: a strict subset of Fluent (messages, `{ $var }` placeables,
//! and plural select expressions) over the bundled `locales/*.ftl` catalogs.
//! The locale lives in memory only; it is never persisted.

use std::collections::HashMap;
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Locale {
    En,
    Ja,
}

impl Locale {
    pub fn tag(self) -> &'static str {
        match self {
            Locale::En => "en",
            Locale::Ja => "ja",
        }
    }

    pub fn other(self) -> Locale {
        match self {
            Locale::En => Locale::Ja,
            Locale::Ja => Locale::En,
        }
    }

    /// Picks the initial locale from browser language tags.
    pub fn from_languages<'a>(langs: impl IntoIterator<Item = &'a str>) -> Locale {
        for l in langs {
            let l = l.to_ascii_lowercase();
            if l.starts_with("ja") {
                return Locale::Ja;
            }
            if l.starts_with("en") {
                return Locale::En;
            }
        }
        Locale::En
    }

    fn plural(self, n: f64) -> &'static str {
        match self {
            Locale::En if n == 1.0 => "one",
            _ => "other",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Arg {
    Num(f64),
    Str(String),
}

impl From<u64> for Arg {
    fn from(v: u64) -> Self {
        Arg::Num(v as f64)
    }
}
impl From<usize> for Arg {
    fn from(v: usize) -> Self {
        Arg::Num(v as f64)
    }
}
impl From<u32> for Arg {
    fn from(v: u32) -> Self {
        Arg::Num(f64::from(v))
    }
}
impl From<String> for Arg {
    fn from(v: String) -> Self {
        Arg::Str(v)
    }
}
impl From<&str> for Arg {
    fn from(v: &str) -> Self {
        Arg::Str(v.to_owned())
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Part {
    Text(String),
    Var(String),
    Select {
        var: String,
        variants: Vec<(String, Vec<Part>)>,
        default: usize,
    },
}

type Catalog = HashMap<String, Vec<Part>>;

fn parse_pattern(src: &str) -> Result<Vec<Part>, String> {
    let chars: Vec<char> = src.chars().collect();
    let (parts, end) = parse_parts(&chars, 0, false)?;
    if end != chars.len() {
        return Err("unbalanced braces".into());
    }
    Ok(parts)
}

fn skip_ws(c: &[char], mut i: usize) -> usize {
    while i < c.len() && c[i].is_whitespace() {
        i += 1;
    }
    i
}

fn ident(c: &[char], mut i: usize) -> (String, usize) {
    let start = i;
    while i < c.len() && (c[i].is_alphanumeric() || c[i] == '_' || c[i] == '-') {
        i += 1;
    }
    (c[start..i].iter().collect(), i)
}

/// Parses until end of input, or (inside a variant) until newline.
fn parse_parts(c: &[char], mut i: usize, variant: bool) -> Result<(Vec<Part>, usize), String> {
    let mut parts = Vec::new();
    let mut text = String::new();
    while i < c.len() {
        match c[i] {
            '\n' if variant => break,
            '}' => break,
            '{' => {
                if !text.is_empty() {
                    parts.push(Part::Text(std::mem::take(&mut text)));
                }
                i = skip_ws(c, i + 1);
                if c.get(i) != Some(&'$') {
                    return Err("expected $variable".into());
                }
                let (var, j) = ident(c, i + 1);
                i = skip_ws(c, j);
                if c.get(i) == Some(&'}') {
                    parts.push(Part::Var(var));
                    i += 1;
                } else if c.get(i) == Some(&'-') && c.get(i + 1) == Some(&'>') {
                    i += 2;
                    let mut variants = Vec::new();
                    let mut default = None;
                    loop {
                        i = skip_ws(c, i);
                        match c.get(i) {
                            Some('}') => {
                                i += 1;
                                break;
                            }
                            Some('*') => {
                                default = Some(variants.len());
                                i += 1;
                            }
                            _ => {}
                        }
                        if c.get(i) != Some(&'[') {
                            return Err("expected [variant]".into());
                        }
                        let (key, j) = ident(c, i + 1);
                        if c.get(j) != Some(&']') {
                            return Err("expected ]".into());
                        }
                        let j = j + 1;
                        let j = j + c[j..].iter().take_while(|ch| **ch == ' ').count();
                        let (vparts, k) = parse_parts(c, j, true)?;
                        variants.push((key, vparts));
                        i = k;
                    }
                    let default = default.ok_or("missing default variant")?;
                    parts.push(Part::Select {
                        var,
                        variants,
                        default,
                    });
                } else {
                    return Err("bad placeable".into());
                }
            }
            ch => {
                text.push(ch);
                i += 1;
            }
        }
    }
    if !text.is_empty() {
        parts.push(Part::Text(text.trim_end_matches('\n').to_owned()));
    }
    Ok((parts, i))
}

fn parse_catalog(src: &str) -> Result<Catalog, String> {
    let mut out = Catalog::new();
    let mut current: Option<(String, String)> = None;
    let flush = |cur: Option<(String, String)>, out: &mut Catalog| -> Result<(), String> {
        if let Some((k, v)) = cur {
            let pattern = parse_pattern(v.trim()).map_err(|e| format!("{k}: {e}"))?;
            if out.insert(k.clone(), pattern).is_some() {
                return Err(format!("duplicate key {k}"));
            }
        }
        Ok(())
    };
    for line in src.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if line.starts_with(' ') {
            let (_, v) = current.as_mut().ok_or("continuation without message")?;
            v.push('\n');
            v.push_str(line.trim());
            continue;
        }
        let (k, v) = line
            .split_once(" = ")
            .ok_or_else(|| format!("bad line: {line}"))?;
        flush(current.take(), &mut out)?;
        current = Some((k.trim().to_owned(), v.to_owned()));
    }
    flush(current.take(), &mut out)?;
    Ok(out)
}

fn catalogs() -> &'static (Catalog, Catalog) {
    static C: OnceLock<(Catalog, Catalog)> = OnceLock::new();
    C.get_or_init(|| {
        (
            parse_catalog(include_str!("../locales/en.ftl")).expect("en.ftl valid"),
            parse_catalog(include_str!("../locales/ja.ftl")).expect("ja.ftl valid"),
        )
    })
}

fn render(locale: Locale, parts: &[Part], args: &[(&str, Arg)], out: &mut String) {
    for p in parts {
        match p {
            Part::Text(t) => out.push_str(t),
            Part::Var(v) => match args.iter().find(|(k, _)| k == v) {
                Some((_, Arg::Str(s))) => out.push_str(s),
                Some((_, Arg::Num(n))) => out.push_str(&fmt_number(*n)),
                None => out.push('…'),
            },
            Part::Select {
                var,
                variants,
                default,
            } => {
                let key = match args.iter().find(|(k, _)| k == var) {
                    Some((_, Arg::Num(n))) => locale.plural(*n),
                    _ => "other",
                };
                let v = variants
                    .iter()
                    .find(|(k, _)| k == key)
                    .unwrap_or(&variants[*default]);
                render(locale, &v.1, args, out);
            }
        }
    }
}

/// Formats a message. Missing keys render as the key itself (and fail tests).
pub fn tf(locale: Locale, key: &str, args: &[(&str, Arg)]) -> String {
    let (en, ja) = catalogs();
    let cat = if locale == Locale::Ja { ja } else { en };
    match cat.get(key) {
        Some(parts) => {
            let mut s = String::new();
            render(locale, parts, args, &mut s);
            s
        }
        None => key.to_owned(),
    }
}

pub fn t(locale: Locale, key: &str) -> String {
    tf(locale, key, &[])
}

pub fn fmt_number(n: f64) -> String {
    if n.fract() != 0.0 {
        return format!("{n:.1}");
    }
    let s = format!("{}", n as i64);
    let neg = s.starts_with('-');
    let digits: Vec<char> = s.trim_start_matches('-').chars().collect();
    let mut out = String::new();
    for (i, ch) in digits.iter().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(*ch);
    }
    if neg {
        format!("-{out}")
    } else {
        out
    }
}

/// IEC byte units, consistent across locales.
pub fn fmt_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if v < 10.0 {
        format!("{v:.1} {}", UNITS[u])
    } else {
        format!("{v:.0} {}", UNITS[u])
    }
}

/// Rounded human duration; never claims sub-second exactness.
pub fn fmt_duration(locale: Locale, secs: f64) -> String {
    let s = secs.max(0.0).round() as u64;
    match locale {
        Locale::En => {
            if s < 60 {
                format!("{} s", s.max(1))
            } else if s < 3600 {
                format!("{} min", (s as f64 / 60.0).round() as u64)
            } else {
                format!("{} h {} min", s / 3600, (s % 3600) / 60)
            }
        }
        Locale::Ja => {
            if s < 60 {
                format!("{}秒", s.max(1))
            } else if s < 3600 {
                format!("{}分", (s as f64 / 60.0).round() as u64)
            } else {
                format!("{}時間{}分", s / 3600, (s % 3600) / 60)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogs_parse_and_have_parity() {
        let (en, ja) = catalogs();
        let mut a: Vec<_> = en.keys().collect();
        let mut b: Vec<_> = ja.keys().collect();
        a.sort();
        b.sort();
        assert_eq!(a, b, "EN/JA key parity");
        assert!(a.len() > 100);
    }

    #[test]
    fn doc06_keys_present() {
        for k in [
            "home.title",
            "home.subtitle",
            "action.send",
            "action.receive",
            "choose.drop",
            "choose.browse",
            "share.new",
            "share.live",
            "share.code",
            "share.refresh",
            "share.overlap",
            "share.keepOpen",
            "share.copy",
            "share.qr",
            "share.stopJoin",
            "share.stop",
            "receive.enter",
            "receive.scan",
            "receive.continue",
            "pair.route",
            "pair.secure",
            "pair.ice",
            "pair.manual",
            "route.direct",
            "route.relay",
            "transfer.accept",
            "transfer.pause",
            "transfer.resume",
            "transfer.cancel",
            "transfer.progress",
            "transfer.speed",
            "transfer.eta",
            "transfer.estimating",
            "transfer.verify",
            "transfer.reconnect",
            "transfer.complete",
            "transfer.ready",
            "transfer.saved",
            "transfer.downloadRequested",
            "transfer.recipient",
            "err.code",
            "err.rate",
            "err.direct",
            "err.camera",
            "err.browserLimit",
            "err.source",
            "err.integrity",
            "err.disk",
            "err.busy",
            "err.unconfirmed",
            "err.broker",
            "action.back",
            "action.retry",
            "action.save",
            "action.discard",
            "confirm.end",
        ] {
            assert_ne!(t(Locale::En, k), k, "{k}");
            assert_ne!(t(Locale::Ja, k), k, "{k}");
        }
    }

    #[test]
    fn exact_doc06_strings() {
        assert_eq!(t(Locale::En, "home.title"), "Files, directly.");
        assert_eq!(t(Locale::Ja, "home.title"), "ファイルを、直接。");
        assert_eq!(
            tf(Locale::En, "share.refresh", &[("seconds", 12u32.into())]),
            "New code in 12s"
        );
        assert_eq!(
            tf(Locale::Ja, "share.refresh", &[("seconds", 12u32.into())]),
            "12秒後にコードを更新"
        );
        assert_eq!(
            tf(
                Locale::Ja,
                "transfer.progress",
                &[("done", "1 MiB".into()), ("total", "2 MiB".into())]
            ),
            "2 MiB中 1 MiB"
        );
    }

    #[test]
    fn plurals() {
        assert_eq!(
            tf(Locale::En, "share.completed", &[("count", 1u32.into())]),
            "1 verified delivery"
        );
        assert_eq!(
            tf(Locale::En, "share.completed", &[("count", 2u32.into())]),
            "2 verified deliveries"
        );
        assert_eq!(
            tf(Locale::Ja, "share.completed", &[("count", 2u32.into())]),
            "検証済みの受け渡し 2 件"
        );
        assert_eq!(
            tf(
                Locale::En,
                "choose.summary",
                &[("count", 1u32.into()), ("size", "5 B".into())]
            ),
            "1 file · 5 B"
        );
    }

    #[test]
    fn no_unrendered_braces() {
        let (en, _) = catalogs();
        for k in en.keys() {
            for l in [Locale::En, Locale::Ja] {
                let s = tf(l, k, &[("count", 3u32.into()), ("seconds", 1u32.into())]);
                assert!(!s.contains('{') && !s.contains('}'), "{k}: {s}");
            }
        }
    }

    #[test]
    fn formats() {
        assert_eq!(fmt_bytes(0), "0 B");
        assert_eq!(fmt_bytes(1536), "1.5 KiB");
        assert_eq!(fmt_bytes(20 << 30), "20 GiB");
        assert_eq!(fmt_number(1234567.0), "1,234,567");
        assert_eq!(fmt_duration(Locale::En, 228.0), "4 min");
        assert_eq!(fmt_duration(Locale::Ja, 45.0), "45秒");
        assert_eq!(fmt_duration(Locale::En, 3720.0), "1 h 2 min");
        assert_eq!(Locale::from_languages(["ja-JP", "en"]), Locale::Ja);
        assert_eq!(Locale::from_languages(["fr"]), Locale::En);
    }

    #[test]
    fn parser_rejects_bad_input() {
        assert!(parse_catalog("a = {").is_err());
        assert!(parse_catalog("a = { x }").is_err());
        assert!(parse_catalog("a = x\na = y").is_err());
        assert!(parse_catalog("a = { $n ->\n [one] x\n}").is_err());
    }
}
