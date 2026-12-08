//! A passkey stored by an older webauthn-rs still signs in.
//!
//! aqua-node, aquafier and siwx-oidc keep each registered passkey as the
//! serialized webauthn-rs `Passkey` (`danger-allow-state-serialisation`). The
//! fixture is such a blob, written by `register_finish` under webauthn-rs
//! `=0.6.1-dev` for `SoftPasskey::new_seeded(7, RP)`. Moving the pin must keep
//! that blob loading, signing in, and serializing back to the same JSON, or
//! every stored credential breaks at once.
//!
//! Regenerate (only when the format is meant to change, never to make this
//! pass): `AQUA_AUTH_WRITE_PASSKEY_FIXTURE=1 cargo test --all-features --test
//! passkey_blob_compat`.

use aqua_auth::webauthn_ceremony::{
    build_webauthn, login_finish, login_start, passkey_from_blob, register_finish, register_start,
    RegisterMode, WebauthnAssertion, WebauthnAttestation, WebauthnConfig,
};
use aqua_auth::{AssertOpts, SoftPasskey};
use base64::Engine as _;
use serde_json::Value;

const RP: &str = "inblock.io";
const ORIGIN: &str = "https://aquafire.local.inblock.io:8443";
const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/passkey-blob-webauthn-rs-0.6.1-dev.json"
);

struct Rp(Vec<String>);
impl WebauthnConfig for Rp {
    fn rp_id(&self) -> &str {
        RP
    }
    fn rp_name(&self) -> &str {
        RP
    }
    fn allowed_origins(&self) -> &[String] {
        &self.0
    }
}

fn challenge_of(options: Value) -> Vec<u8> {
    let s = options
        .pointer("/publicKey/challenge")
        .and_then(Value::as_str)
        .expect("publicKey.challenge");
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .expect("base64url challenge")
}

#[test]
fn a_passkey_stored_under_0_6_1_dev_still_signs_in() {
    let webauthn = build_webauthn(&Rp(vec![ORIGIN.to_owned()])).unwrap();
    let pk = SoftPasskey::new_seeded(7, RP);

    if std::env::var_os("AQUA_AUTH_WRITE_PASSKEY_FIXTURE").is_some() {
        let started = register_start(&webauthn, &RegisterMode::Anonymous).unwrap();
        let challenge = challenge_of(serde_json::to_value(&started.options).unwrap());
        let att: WebauthnAttestation =
            serde_json::from_value(pk.attestation_none(&challenge, ORIGIN)).unwrap();
        let reg = register_finish(&webauthn, &att, &started.state, None, None, None).unwrap();
        std::fs::write(FIXTURE, &reg.credential.public_key).unwrap();
    }

    let stored = std::fs::read(FIXTURE).expect("fixture blob");
    let passkey = passkey_from_blob(&stored).expect("the stored blob still deserializes");

    // Same JSON back: a consumer that re-saves the credential after a login
    // (counter update) writes what an older reader still understands.
    let reserialized: Value = serde_json::to_value(&passkey).unwrap();
    let original: Value = serde_json::from_slice(&stored).unwrap();
    assert_eq!(reserialized, original, "the Passkey JSON changed shape");

    let (options, state) = login_start(&webauthn, std::slice::from_ref(&passkey)).unwrap();
    let challenge = challenge_of(serde_json::to_value(&options).unwrap());
    let a = pk.assert(&AssertOpts::new(&challenge, ORIGIN));
    let a: WebauthnAssertion = serde_json::from_value(serde_json::to_value(&a).unwrap()).unwrap();
    let done = login_finish(&webauthn, &a, &state).expect("the stored passkey signs in");
    assert_eq!(done.credential_id.0, pk.credential_id);
}
