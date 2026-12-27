//! A strict parser for the Prometheus text format (version 0.0.4), as far as powgate uses
//! it: counters and gauges without timestamps. It follows the description of the format,
//! not powgate's code, and panics at everything that is not exactly right.

use std::collections::{BTreeMap, BTreeSet};

/// Label names and values of a series, by name.
pub type Labels = BTreeMap<String, String>;

/// A parsed `/metrics` text.
#[derive(Debug)]
pub struct Scrape {
    families: BTreeMap<String, Family>,
}

#[derive(Debug)]
struct Family {
    /// `counter` or `gauge`.
    kind: String,
    samples: BTreeMap<Labels, f64>,
}

impl Scrape {
    pub fn parse(text: &str) -> Scrape {
        assert!(text.ends_with('\n'), "the last line does not end");
        let mut families: BTreeMap<String, Family> = BTreeMap::new();
        // The family whose lines are being read, and what may come next.
        let mut current = String::new();
        let mut typed = true;
        for line in text.trim_end_matches('\n').split('\n') {
            let context = || format!("in line {line:?}");
            assert_eq!(line.trim(), line, "{}", context());
            assert!(!line.contains(['\r', '\t']), "{}", context());
            if let Some(help) = line.strip_prefix("# HELP ") {
                assert!(typed, "no TYPE for {current}");
                let (name, help) = help.split_once(' ').unwrap_or_else(|| panic!("{line}"));
                assert_name(name, true);
                assert!(!help.is_empty() && !help.contains('\\'), "{}", context());
                let known = families.contains_key(name);
                assert!(!known, "the lines of {name} are not in one group");
                current = name.to_owned();
                typed = false;
            } else if let Some(kind) = line.strip_prefix("# TYPE ") {
                let (name, kind) = kind.split_once(' ').unwrap_or_else(|| panic!("{line}"));
                assert!(!typed && name == current, "{}", context());
                assert!(matches!(kind, "counter" | "gauge"), "{}", context());
                assert_eq!(name.ends_with("_total"), kind == "counter", "{}", context());
                let family = Family {
                    kind: kind.to_owned(),
                    samples: BTreeMap::new(),
                };
                families.insert(name.to_owned(), family);
                typed = true;
            } else {
                let (name, labels, value) = parse_sample(line);
                assert!(typed && name == current, "{}", context());
                let family = families.get_mut(name).unwrap();
                if family.kind == "counter" {
                    assert!(value.fract() == 0.0, "{}", context());
                }
                let duplicate = family.samples.insert(labels, value);
                assert!(duplicate.is_none(), "duplicate series {}", context());
            }
        }
        assert!(typed, "no TYPE for {current}");
        for (name, family) in &families {
            assert!(!family.samples.is_empty(), "{name} has no samples");
        }
        Scrape { families }
    }

    /// Name and type of every family.
    pub fn families(&self) -> Vec<(&str, &str)> {
        self.families
            .iter()
            .map(|(name, family)| (name.as_str(), family.kind.as_str()))
            .collect()
    }

    /// Whether there is a family with this name.
    pub fn has(&self, name: &str) -> bool {
        self.families.contains_key(name)
    }

    fn samples(&self, name: &str) -> &BTreeMap<Labels, f64> {
        let family = self.families.get(name);
        &family.unwrap_or_else(|| panic!("no {name}")).samples
    }

    /// The labels of every series of a family.
    pub fn series(&self, name: &str) -> Vec<&Labels> {
        self.samples(name).keys().collect()
    }

    /// Every value that `label` has in a family.
    pub fn values(&self, name: &str, label: &str) -> BTreeSet<&str> {
        self.samples(name)
            .keys()
            .filter_map(|labels| labels.get(label).map(String::as_str))
            .collect()
    }

    /// The value of the series with exactly these labels.
    #[track_caller]
    pub fn get(&self, name: &str, labels: &[(&str, &str)]) -> f64 {
        let labels = labels
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        match self.samples(name).get(&labels) {
            Some(value) => *value,
            None => panic!("no {name} with {labels:?}: {:?}", self.series(name)),
        }
    }

    /// The sum of the series that have (at least) these labels.
    pub fn sum(&self, name: &str, labels: &[(&str, &str)]) -> f64 {
        self.samples(name)
            .iter()
            .filter(|(series, _)| {
                labels
                    .iter()
                    .all(|(name, value)| series.get(*name).is_some_and(|v| v == value))
            })
            .map(|(_, value)| value)
            .sum()
    }

    /// The series of a counter that are not 0, as the values of `label` with their counts,
    /// added up over the other labels.
    pub fn counted(&self, name: &str, label: &str) -> BTreeMap<&str, u64> {
        let mut counts = BTreeMap::new();
        for (labels, value) in self.samples(name) {
            if *value > 0.0 {
                *counts.entry(labels[label].as_str()).or_default() += *value as u64;
            }
        }
        counts
    }
}

/// `[a-zA-Z_:][a-zA-Z0-9_:]*`, without the colons for a label.
fn assert_name(name: &str, metric: bool) {
    let valid = |c: char| c.is_ascii_alphanumeric() || c == '_' || (metric && c == ':');
    assert!(
        !name.is_empty() && name.chars().all(valid) && !name.starts_with(|c: char| c.is_numeric()),
        "invalid name {name:?}"
    );
}

/// `name value` or `name{label="value",...} value`.
fn parse_sample(line: &str) -> (&str, Labels, f64) {
    let end = line
        .find(['{', ' '])
        .unwrap_or_else(|| panic!("no value in {line:?}"));
    let (name, rest) = line.split_at(end);
    assert_name(name, true);
    let mut labels = Labels::new();
    let value = match rest.strip_prefix('{') {
        None => rest,
        Some(mut rest) => loop {
            let (label, quoted) = rest.split_once("=\"").unwrap_or_else(|| panic!("{line}"));
            assert_name(label, false);
            assert!(!label.starts_with("__"), "{line}");
            let (value, after) = parse_quoted(quoted);
            let duplicate = labels.insert(label.to_owned(), value);
            assert!(duplicate.is_none(), "{label} twice in {line}");
            match after.split_at(1) {
                (",", more) => rest = more,
                ("}", value) => break value,
                _ => panic!("{line}"),
            }
        },
    };
    let value = value.strip_prefix(' ').unwrap_or_else(|| panic!("{line}"));
    // Digits with at most one point: no sign, exponent, NaN, infinity or timestamp.
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let plain = match value.split_once('.') {
        Some((whole, fraction)) => digits(whole) && digits(fraction),
        None => digits(value),
    };
    assert!(plain, "{line}");
    (name, labels, value.parse().unwrap())
}

/// A label value up to its closing quote, unescaped, and what follows the quote.
fn parse_quoted(text: &str) -> (String, &str) {
    let mut value = String::new();
    let mut chars = text.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => return (value, &text[at + 1..]),
            '\\' => match chars.next() {
                Some((_, '\\')) => value.push('\\'),
                Some((_, '"')) => value.push('"'),
                Some((_, 'n')) => value.push('\n'),
                other => panic!("invalid escape {other:?} in {text:?}"),
            },
            _ => value.push(c),
        }
    }
    panic!("no closing quote in {text:?}");
}

#[test]
fn the_parser_reads_what_is_right() {
    let scrape = Scrape::parse(
        "# HELP a_total Some help.\n# TYPE a_total counter\na_total{x=\"1\",y=\"q\\\"b\\\\n\\n\"} 3\n\
         a_total{x=\"2\"} 4\n# HELP b More.\n# TYPE b gauge\nb 0.25\n",
    );
    assert_eq!(scrape.families(), [("a_total", "counter"), ("b", "gauge")]);
    assert_eq!(
        scrape.get("a_total", &[("y", "q\"b\\n\n"), ("x", "1")]),
        3.0
    );
    assert_eq!(scrape.sum("a_total", &[]), 7.0);
    assert_eq!(scrape.sum("a_total", &[("x", "2")]), 4.0);
    assert_eq!(scrape.get("b", &[]), 0.25);
}

#[test]
fn the_parser_refuses_what_is_wrong() {
    let head = "# HELP a Help.\n# TYPE a gauge\n";
    for (wrong, text) in [
        ("no final line break", format!("{head}a 1")),
        ("empty line", format!("{head}\na 1\n")),
        ("no samples", head.to_owned()),
        ("no TYPE", "# HELP a Help.\na 1\n".to_owned()),
        ("no HELP", "# TYPE a gauge\na 1\n".to_owned()),
        ("only a sample", "a 1\n".to_owned()),
        ("HELP twice", format!("{head}a 1\n{head}a{{x=\"1\"}} 1\n")),
        ("TYPE twice", format!("{head}# TYPE a gauge\na 1\n")),
        ("sample of another family", format!("{head}b 1\n")),
        ("duplicate series", format!("{head}a 1\na 2\n")),
        (
            "duplicate series in another order",
            format!("{head}a{{x=\"1\",y=\"2\"}} 1\na{{y=\"2\",x=\"1\"}} 1\n"),
        ),
        ("label twice", format!("{head}a{{x=\"1\",x=\"2\"}} 1\n")),
        ("invalid label name", format!("{head}a{{1x=\"1\"}} 1\n")),
        ("raw quote", format!("{head}a{{x=\"a\"b\"}} 1\n")),
        ("unknown escape", format!("{head}a{{x=\"\\t\"}} 1\n")),
        ("open label", format!("{head}a{{x=\"1}} 1\n")),
        ("NaN", format!("{head}a NaN\n")),
        ("infinity", format!("{head}a +Inf\n")),
        ("negative", format!("{head}a -1\n")),
        ("timestamp", format!("{head}a 1 1700000000000\n")),
        (
            "gauge called _total",
            "# HELP a_total H.\n# TYPE a_total gauge\na_total 1\n".to_owned(),
        ),
        (
            "counter without _total",
            "# HELP a H.\n# TYPE a counter\na 1\n".to_owned(),
        ),
        (
            "fraction in a counter",
            "# HELP a_total H.\n# TYPE a_total counter\na_total 1.5\n".to_owned(),
        ),
    ] {
        let parsed = std::panic::catch_unwind(|| Scrape::parse(&text));
        assert!(parsed.is_err(), "{wrong}: {text}");
    }
}
