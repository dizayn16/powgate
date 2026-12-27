//! Target `answer_header`: the header `X-Powgate-Answer` (PROTOCOL.md §7.11).
//!
//! Lines give the difficulties of the levels and the value of the header; other lines are
//! ignored:
//!
//! ```text
//! bits 16
//! bits 20
//! value challenge=16
//! ```
//!
//! Properties:
//!
//! * a value is accepted if and only if powgate could have written it: the reference is the
//!   list of all such values;
//! * what is accepted is written back as the same bytes.

use std::collections::HashMap;
use std::sync::LazyLock;

use powgate::answer_header::{AnswerHeader, Reason};

use crate::Reached;
use crate::input;

/// Most difficulties read from an input.
const MAX_LEVELS: usize = 8;

/// Every `429` that a value can describe.
static REFUSALS: LazyLock<HashMap<String, AnswerHeader>> = LazyLock::new(|| {
    let mut refusals = HashMap::new();
    for (name, reason) in [
        ("challenge_required", Reason::ChallengeRequired),
        ("rate_limited", Reason::RateLimited),
    ] {
        for retry_after in 1..=3600 {
            let answer = AnswerHeader::TooManyRequests {
                reason,
                retry_after,
            };
            refusals.insert(format!("{name}={retry_after}"), answer);
        }
    }
    refusals
});

/// Runs one input.
pub fn check(data: &[u8], reached: Reached) {
    let mut levels: Vec<u8> = Vec::new();
    let mut value: &[u8] = b"";
    for line in input::lines(data) {
        match input::keyword(line) {
            (b"bits", bits) if levels.len() < MAX_LEVELS => {
                levels.extend(input::number::<u8>(bits))
            }
            (b"value", bytes) => value = bytes,
            _ => {}
        }
    }

    let challenge = |bits: u8| {
        (
            format!("challenge={bits}"),
            AnswerHeader::Challenge { bits },
        )
    };
    let text = input::text(value);
    let expected = text.and_then(|text| {
        let challenges = levels.iter().map(|&bits| challenge(bits));
        let known = challenges.into_iter().find(|(written, _)| written == text);
        known
            .map(|(_, answer)| answer)
            .or_else(|| REFUSALS.get(text).copied())
    });
    let shown = || String::from_utf8_lossy(data).into_owned();
    let answer = AnswerHeader::parse(value, |bits| levels.contains(&bits));
    assert_eq!(answer, expected, "\n{}", shown());

    match answer {
        Some(answer) => {
            assert_eq!(answer.to_string().as_bytes(), value, "\n{}", shown());
            reached(match answer {
                AnswerHeader::Challenge { .. } => "value: a challenge",
                AnswerHeader::TooManyRequests {
                    reason: Reason::ChallengeRequired,
                    ..
                } => "value: challenge_required",
                AnswerHeader::TooManyRequests { .. } => "value: rate_limited",
            });
            if text.is_some_and(|text| text.ends_with("=3600")) {
                reached("value: the longest wait");
            }
        }
        None if (0..=u8::MAX).any(|bits| Some(&challenge(bits).0[..]) == text) => {
            reached("value: a challenge that no level asks for");
        }
        None => reached("value: rejected"),
    }
}
