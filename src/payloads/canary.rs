//! Canaries, and the prefix that every marker FastXSS sends starts with.
//!
//! - **The prefix** (`--canary-prefix`, default [`DEFAULT_CANARY_PREFIX`])
//!   starts every marker: canaries (`<prefix>` + 8 random characters), the
//!   parameter miner's marker, the CRLF and WAF probes' values and parameter
//!   names, the DOM scanner's parameter name and the stored scanner's
//!   cache-busting parameter. An orchestrator can pass its run token as the
//!   prefix, so every marker-carrying request can be attributed to its run
//!   (decision e, Cameron, 2026-11-30).
//! - **The random part never forms a brand string** ([`BRAND_STRINGS`]), on
//!   its own or joined to the prefix (decision d, Cameron, 2026-11-30). A
//!   draw that does is thrown away and drawn again. Only brand strings that
//!   the random part adds count, so a prefix that already contains one (the
//!   operator's choice) can't make the generator loop for ever.

use rand::Rng;

/// The prefix when `--canary-prefix` isn't given.
pub const DEFAULT_CANARY_PREFIX: &str = "fxss";

/// Longest accepted `--canary-prefix`.
pub const MAX_CANARY_PREFIX_LEN: usize = 16;

/// Random characters after the prefix in a canary.
pub const CANARY_RANDOM_LEN: usize = 8;

/// The characters the random part is drawn from.
const CANARY_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

/// Strings a random part must never produce (decision d).
pub const BRAND_STRINGS: [&str; 4] = ["k9", "kanine", "fastxss", "sero"];

/// clap value parser for `--canary-prefix`: 1 to 16 characters, a lowercase
/// letter followed by lowercase letters and digits. That keeps a canary a
/// valid DNS label, JavaScript identifier fragment and regex literal.
pub fn parse_canary_prefix(raw: &str) -> Result<String, String> {
    let rule = "use 1 to 16 characters: a lowercase letter, then lowercase letters or digits";
    if raw.is_empty() || raw.len() > MAX_CANARY_PREFIX_LEN {
        return Err(format!("the prefix is {} characters; {rule}", raw.len()));
    }
    let mut bytes = raw.bytes();
    let first_ok = bytes.next().is_some_and(|b| b.is_ascii_lowercase());
    let rest_ok = bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if !(first_ok && rest_ok) {
        return Err(format!("the prefix isn't valid; {rule}"));
    }
    Ok(raw.to_string())
}

/// One random part: [`CANARY_RANDOM_LEN`] characters from `[a-z0-9]`.
pub fn random_part<R: Rng + ?Sized>(rng: &mut R) -> String {
    (0..CANARY_RANDOM_LEN)
        .map(|_| CANARY_ALPHABET[rng.gen_range(0..CANARY_ALPHABET.len())] as char)
        .collect()
}

/// Whether `random`, put after `prefix`, adds no brand string: it contains
/// none itself, and the joined canary contains no more of any brand string
/// than the prefix alone does (so none forms across the join).
pub fn adds_no_brand(prefix: &str, random: &str) -> bool {
    let joined = format!("{prefix}{random}");
    BRAND_STRINGS.iter().all(|brand| {
        !random.contains(brand) && joined.matches(brand).count() == prefix.matches(brand).count()
    })
}

/// A canary: `prefix` followed by the first random part from `draw` that
/// adds no brand string. `draw` is injectable so tests can force a brand
/// string; [`new_canary`] uses the thread's RNG.
pub fn canary_from(prefix: &str, mut draw: impl FnMut() -> String) -> String {
    loop {
        let random = draw();
        if adds_no_brand(prefix, &random) {
            return format!("{prefix}{random}");
        }
    }
}

/// A fresh canary for `prefix`.
pub fn new_canary(prefix: &str) -> String {
    let mut rng = rand::thread_rng();
    canary_from(prefix, || random_part(&mut rng))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    /// A `draw` that returns `parts` in order and counts its calls.
    fn scripted(parts: &[&str]) -> (impl FnMut() -> String, std::rc::Rc<std::cell::Cell<usize>>) {
        let parts: Vec<String> = parts.iter().map(|s| s.to_string()).collect();
        let calls = std::rc::Rc::new(std::cell::Cell::new(0));
        let counter = calls.clone();
        let draw = move || {
            let i = counter.get();
            counter.set(i + 1);
            parts
                .get(i)
                .cloned()
                .unwrap_or_else(|| panic!("draw called {} times; only {} parts", i + 1, parts.len()))
        };
        (draw, calls)
    }

    fn assert_well_formed(prefix: &str, canary: &str) {
        let random = canary
            .strip_prefix(prefix)
            .unwrap_or_else(|| panic!("{canary} doesn't start with {prefix}"));
        assert_eq!(random.len(), CANARY_RANDOM_LEN, "{canary}");
        assert!(
            random.bytes().all(|b| CANARY_ALPHABET.contains(&b)),
            "{canary}"
        );
        assert!(adds_no_brand(prefix, random), "{canary} adds a brand string");
    }

    #[test]
    fn prefix_accepts_letters_then_letters_and_digits() {
        for ok in ["fxss", "i7b7da811", "a", "abcdefghij012345"] {
            assert_eq!(parse_canary_prefix(ok).as_deref(), Ok(ok));
        }
    }

    #[test]
    fn prefix_rejects_everything_else() {
        for bad in [
            "",
            "abcdefghij0123456", // 17
            "7b7da811",
            "Fxss",
            "fxSS",
            "fx-ss",
            "fx_ss",
            "fx.ss",
            "fx ss",
            " fxss",
            "fxss\n",
            "\u{fb00}ss",
        ] {
            assert!(parse_canary_prefix(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_draw_containing_a_brand_string_is_drawn_again() {
        let (draw, calls) = scripted(&[
            "ab12k9cd", "kanine00", "x1sero2y", "fastxss0", "abcdefgh",
        ]);
        assert_eq!(canary_from("fxss", draw), "fxssabcdefgh");
        assert_eq!(calls.get(), 5);
    }

    #[test]
    fn a_brand_string_across_the_join_is_drawn_again() {
        // "abk" + "9…" would form k9; "kanin" + "e…" kanine; "se" + "ro…" sero;
        // "fastxs" + "s…" fastxss.
        for (prefix, bad) in [
            ("abk", "9aaaaaaa"),
            ("kanin", "e0000000"),
            ("se", "ro000000"),
            ("fastxs", "s0000000"),
        ] {
            let (draw, calls) = scripted(&[bad, "aaaaaaaa"]);
            assert_eq!(canary_from(prefix, draw), format!("{prefix}aaaaaaaa"));
            assert_eq!(calls.get(), 2, "{prefix}");
        }
    }

    #[test]
    fn a_prefix_that_contains_a_brand_string_does_not_loop() {
        // The operator's prefix is kept as it is; only what the draw adds counts.
        for prefix in ["k9", "sero", "kanine", "fastxss", "ak9b"] {
            let (draw, calls) = scripted(&["aaaaaaaa"]);
            assert_eq!(canary_from(prefix, draw), format!("{prefix}aaaaaaaa"));
            assert_eq!(calls.get(), 1, "{prefix}");
        }
        // A second copy is still refused.
        let (draw, calls) = scripted(&["k9aaaaaa", "bbbbbbbb"]);
        assert_eq!(canary_from("k9", draw), "k9bbbbbbbb");
        assert_eq!(calls.get(), 2);
        let (draw, calls) = scripted(&["9aaaaaaa", "bbbbbbbb"]);
        assert_eq!(canary_from("k9k", draw), "k9kbbbbbbbb");
        assert_eq!(calls.get(), 2);
    }

    /// Property-style: many seeded draws, for prefixes that end in part of a
    /// brand string. Every canary is well formed and adds no brand string,
    /// and the filter really did throw draws away.
    #[test]
    fn seeded_draws_never_add_a_brand_string() {
        let mut rejected = 0usize;
        for (seed, prefix) in [
            "fxss", "i7b7da811", "k", "abk", "kanin", "se", "ser", "fastxs", "z",
        ]
        .into_iter()
        .enumerate()
        {
            let mut rng = StdRng::seed_from_u64(0x5eed_0000 + seed as u64);
            for _ in 0..20_000 {
                let mut draws = 0usize;
                let canary = canary_from(prefix, || {
                    draws += 1;
                    random_part(&mut rng)
                });
                rejected += draws - 1;
                assert_well_formed(prefix, &canary);
            }
        }
        // About 1 draw in 150 contains k9 alone.
        assert!(rejected > 100, "only {rejected} draws were thrown away");
    }

    #[test]
    fn thread_rng_canaries_never_add_a_brand_string() {
        for prefix in [DEFAULT_CANARY_PREFIX, "i7b7da811", "abk"] {
            for _ in 0..20_000 {
                assert_well_formed(prefix, &new_canary(prefix));
            }
        }
    }

    #[test]
    fn the_longest_canary_is_a_valid_dns_label() {
        assert!(MAX_CANARY_PREFIX_LEN + CANARY_RANDOM_LEN <= 63);
    }
}
