//! The header `X-Powgate-Answer` (PROTOCOL.md §7.11): a refusal in a few bytes.
//!
//! Nginx can ask powgate about every request (`auth_request`), but of the answer it keeps
//! only the status and the headers, not the page. So powgate describes the page in this
//! header, and Nginx sends it back with a second request, which powgate answers with that
//! page.
//!
//! ```text
//! X-Powgate-Answer = "challenge" "=" bits     ; 503 with the challenge page
//!                  / reason "=" seconds       ; 429, with Retry-After
//! reason           = "challenge_required" / "rate_limited"
//! ```
//!
//! Both numbers are canonical decimals (§2.4). What is written is also read, and nothing
//! else is: there is one spelling for each answer.
//!
//! The header is a note of powgate to itself, not an authorization, so it is not signed.
//! Visitors who get to send it see a page that powgate shows to everybody it refuses, made
//! for themselves, and get no further with it.

use std::fmt;

use crate::token::parse_canonical_decimal;

/// The name of the header, in lowercase.
pub const NAME: &str = "x-powgate-answer";

/// The longest `Retry-After` that the header can carry, in seconds. No limiter says more
/// than a few: the slowest that has a say in a check admits one request per second.
pub const MAX_RETRY_AFTER_SECS: u64 = 3600;

/// Why a `429` was sent (PROTOCOL.md §7.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reason {
    /// Decision `TooManyRequests`: no satisfying token.
    ChallengeRequired,
    /// A rate limiter refused the request, or its IP block has no place left for a
    /// request in flight.
    RateLimited,
}

impl Reason {
    /// The `"error"` value and the `{{POWGATE_REASON}}` replacement.
    pub fn code(self) -> &'static str {
        match self {
            Reason::ChallengeRequired => "challenge_required",
            Reason::RateLimited => "rate_limited",
        }
    }
}

/// A value of the header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AnswerHeader {
    /// `503` with the challenge page.
    Challenge {
        /// The total difficulty of the challenge.
        bits: u8,
    },
    /// `429`.
    TooManyRequests {
        /// What the answer says about the cause.
        reason: Reason,
        /// `Retry-After`, in seconds: 1 to [`MAX_RETRY_AFTER_SECS`]. Any other number is
        /// written as the nearest of these.
        retry_after: u64,
    },
}

impl AnswerHeader {
    /// Reads a field value, which must be exactly what [`fmt::Display`] writes. `asks_for`
    /// says whether powgate can ask for a challenge of so many bits: another challenge is
    /// none that it could have described.
    pub fn parse(value: &[u8], asks_for: impl Fn(u8) -> bool) -> Option<AnswerHeader> {
        let equals = value.iter().position(|&b| b == b'=')?;
        let (name, number) = value.split_at_checked(equals)?;
        let number = parse_canonical_decimal(number.strip_prefix(b"=")?)?;
        if name == b"challenge" {
            let bits = u8::try_from(number).ok().filter(|&bits| asks_for(bits))?;
            return Some(AnswerHeader::Challenge { bits });
        }
        let reason = [Reason::ChallengeRequired, Reason::RateLimited]
            .into_iter()
            .find(|reason| reason.code().as_bytes() == name)?;
        (1..=MAX_RETRY_AFTER_SECS)
            .contains(&number)
            .then_some(AnswerHeader::TooManyRequests {
                reason,
                retry_after: number,
            })
    }
}

impl fmt::Display for AnswerHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AnswerHeader::Challenge { bits } => write!(f, "challenge={bits}"),
            AnswerHeader::TooManyRequests {
                reason,
                retry_after,
            } => {
                let seconds = retry_after.clamp(&1, &MAX_RETRY_AFTER_SECS);
                write!(f, "{}={seconds}", reason.code())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn asks_for(bits: u8) -> bool {
        [16, 20].contains(&bits)
    }

    fn parse(value: &str) -> Option<AnswerHeader> {
        AnswerHeader::parse(value.as_bytes(), asks_for)
    }

    fn refused(reason: Reason, retry_after: u64) -> AnswerHeader {
        AnswerHeader::TooManyRequests {
            reason,
            retry_after,
        }
    }

    #[test]
    fn values() {
        for (answer, value) in [
            (AnswerHeader::Challenge { bits: 16 }, "challenge=16"),
            (AnswerHeader::Challenge { bits: 20 }, "challenge=20"),
            (
                refused(Reason::ChallengeRequired, 30),
                "challenge_required=30",
            ),
            (refused(Reason::RateLimited, 1), "rate_limited=1"),
            (refused(Reason::RateLimited, 3600), "rate_limited=3600"),
        ] {
            assert_eq!(answer.to_string(), value);
            assert_eq!(parse(value), Some(answer));
        }
        // The strange cases are among the vectors (`answer_header_cases`).
        for value in ["", "challenge", "challenge=18", "rate_limited=0", "x=1"] {
            assert_eq!(parse(value), None, "{value:?}");
        }
    }

    #[test]
    fn what_is_written_can_be_read_however_long_the_wait() {
        for (seconds, written) in [
            (0, "rate_limited=1"),
            (1, "rate_limited=1"),
            (3600, "rate_limited=3600"),
            (3601, "rate_limited=3600"),
            (u64::MAX, "rate_limited=3600"),
        ] {
            let value = refused(Reason::RateLimited, seconds).to_string();
            assert_eq!(value, written);
            assert!(parse(&value).is_some());
        }
    }

    /// Values, and what is nearly one.
    fn arb_value() -> impl Strategy<Value = Vec<u8>> {
        let name = prop_oneof![
            4 => Just("challenge".to_owned()),
            4 => Just("challenge_required".to_owned()),
            4 => Just("rate_limited".to_owned()),
            1 => "[ a-zA-Z_=]{0,12}",
        ];
        let number = prop_oneof![
            4 => (0u64..4000).prop_map(|n| n.to_string()),
            1 => any::<u64>().prop_map(|n| n.to_string()),
            1 => "[-+ 0-9a-fx.,;=]{0,8}",
        ];
        prop_oneof![
            8 => (name, "[= ]{0,2}|=", number)
                .prop_map(|(name, equals, number)| format!("{name}{equals}{number}").into_bytes()),
            1 => proptest::collection::vec(any::<u8>(), 0..40),
        ]
    }

    proptest! {
        #[test]
        fn only_what_powgate_writes_is_read(value in arb_value()) {
            if let Some(answer) = AnswerHeader::parse(&value, asks_for) {
                prop_assert_eq!(answer.to_string().into_bytes(), value);
                match answer {
                    AnswerHeader::Challenge { bits } => prop_assert!(asks_for(bits)),
                    AnswerHeader::TooManyRequests { retry_after, .. } => {
                        prop_assert!((1..=MAX_RETRY_AFTER_SECS).contains(&retry_after));
                    }
                }
            }
        }

        #[test]
        fn everything_that_powgate_writes_is_read(bits in any::<u8>(), seconds in any::<u64>()) {
            let challenge = AnswerHeader::Challenge { bits };
            let value = challenge.to_string();
            prop_assert_eq!(AnswerHeader::parse(value.as_bytes(), |b| b == bits), Some(challenge));
            prop_assert_eq!(AnswerHeader::parse(value.as_bytes(), |b| b != bits), None);
            for reason in [Reason::ChallengeRequired, Reason::RateLimited] {
                let value = refused(reason, seconds).to_string();
                let retry_after = seconds.clamp(1, MAX_RETRY_AFTER_SECS);
                prop_assert_eq!(parse(&value), Some(refused(reason, retry_after)));
            }
        }
    }
}
