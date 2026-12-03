//! Protocol 30 ledger headers. From protocol 30 the network's `scpValue`
//! carries `STELLAR_VALUE_SIGNED_MS`: the close time in milliseconds next to
//! the value signature. The fixture is a bundle for mainnet ledger 65802222
//! (closed 2026-12-03) built by exnode, with an invocation claim for
//! transaction 605d2f42…5b9e.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use externalize_core::xdr::*;
use externalize_core::{Bundle, Error, TrustSet};
use sha2::Digest;

const BUNDLE: &str = include_str!("fixtures/mainnet/bundle-65802222.json");
const LEDGER: u32 = 65_802_222;

fn trust() -> TrustSet {
    TrustSet::from_toml(include_str!("../../../trust/public.toml")).unwrap()
}

fn bundle() -> Bundle {
    Bundle::from_json(BUNDLE).unwrap()
}

fn header_hash(h: &LedgerHeader) -> Hash {
    Hash(sha2::Sha256::digest(h.to_xdr(Limits::none()).unwrap()).into())
}

#[test]
fn the_header_uses_millisecond_close_times() {
    let b = bundle();
    let h = &b.ledger.0.header;
    assert!(h.ledger_version >= 30, "fixture should come from protocol 30 or later");
    let StellarValueExt::SignedMs(v) = &h.scp_value.ext else {
        panic!("expected STELLAR_VALUE_SIGNED_MS, got {:?}", h.scp_value.ext.discriminant());
    };
    assert_eq!(v.close_time_ms.0 / 1000, h.scp_value.close_time.0, "closeTime == closeTimeMs / 1000");
}

#[test]
fn a_protocol_30_bundle_verifies() {
    let verified = bundle().verify(&trust()).unwrap();
    assert_eq!(verified.ledger.sequence(), LEDGER);
    assert_eq!(verified.claims.len(), 1);
    assert!(verified.claims.iter().all(|(_, ok)| *ok));
}

#[test]
fn the_millisecond_close_time_is_covered_by_the_signatures() {
    // Shift the close time by one millisecond and make the header
    // self-consistent again. The validators signed the original scpValue, so
    // the bundle must be rejected.
    let mut b = bundle();
    let header = &mut b.ledger.0.header;
    let StellarValueExt::SignedMs(v) = &mut header.scp_value.ext else { panic!("not SIGNED_MS") };
    v.close_time_ms.0 = v.close_time_ms.0.wrapping_add(1);
    b.ledger.0.hash = header_hash(header);
    let err = b.verify(&trust()).unwrap_err();
    assert!(!matches!(err, Error::MissingData(_)), "rejected for the wrong reason: {err:?}");
}

#[test]
fn the_fixture_round_trips_byte_for_byte() {
    let json = bundle().to_json().unwrap() + "\n";
    assert_eq!(BUNDLE.replace("\r\n", "\n"), json, "exnode and externalize must agree on the encoding");
}
