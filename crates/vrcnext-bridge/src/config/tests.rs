//! `--allow-origin` refuses the origins the guard admits on its own.

#![allow(
    clippy::expect_used,
    reason = "a test fails loudly on the first broken expectation"
)]

use clap::Parser as _;

use super::Config;

#[test]
fn opaque_origins_cannot_be_allow_listed() {
    for origin in ["null", "file://"] {
        let error = Config::try_parse_from(["vrcnext-bridge", "--allow-origin", origin])
            .expect_err("refused")
            .to_string();
        assert!(error.contains("/v1/ws"), "{error}");
    }
}

#[test]
fn other_origins_can_be_allow_listed() {
    let config = Config::try_parse_from(["vrcnext-bridge", "--allow-origin", "https://a.example"])
        .expect("parses");
    assert_eq!(config.allow_origins, ["https://a.example"]);
}
