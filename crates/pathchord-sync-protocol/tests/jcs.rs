use std::fmt::Write;

use pathchord_sync_protocol::jcs::{canonicalize, parse_strict};
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
struct Case {
    name: String,
    source: String,
    canonical: String,
    sha256: String,
    #[serde(default)]
    yaml: Vec<String>,
}

#[derive(Deserialize)]
struct Fixtures {
    valid: Vec<Case>,
    invalid: Vec<String>,
}

#[test]
fn canonical_bytes_and_digests_match_typescript_vectors() {
    let fixtures: Fixtures =
        serde_json::from_str(include_str!("../../../sync/fixtures/jcs.json")).unwrap();
    for case in fixtures.valid {
        let expected = case.canonical.as_bytes();
        let parsed =
            parse_strict(&case.source).unwrap_or_else(|error| panic!("{}: {error}", case.name));
        let bytes = canonicalize(&parsed).unwrap();
        assert_eq!(bytes, expected, "{}", case.name);
        let mut digest = String::new();
        for byte in Sha256::digest(&bytes) {
            write!(digest, "{byte:02x}").unwrap();
        }
        assert_eq!(digest, case.sha256);
        assert_eq!(
            canonicalize(&parse_strict(&case.canonical).unwrap()).unwrap(),
            expected
        );
        for yaml in case.yaml {
            assert_eq!(
                canonicalize(&serde_yaml::from_str(&yaml).unwrap()).unwrap(),
                expected
            );
        }
    }
    for source in fixtures.invalid {
        assert!(parse_strict(&source).is_err(), "{source}");
    }
}

#[test]
fn rejects_integer_rounding_and_excessive_nesting() {
    assert!(canonicalize(&serde_json::json!(u64::MAX)).is_err());
    let nested = |depth| format!("{}0{}", "[".repeat(depth), "]".repeat(depth));
    assert!(parse_strict(&nested(127)).is_ok());
    assert!(parse_strict(&nested(128)).is_err());
}
