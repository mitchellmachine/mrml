//! An independent ephemeral RSA key signed this synthetic token. Only its
//! public modulus and the test token are kept in the repository.
use crate::{Error, oauth::verified_subject};
use mrml_json::json;
const N: &str = "9SfDdGhqndvCtsm8SuXaeLXkMXfFiRUnAK2qhUvG6sbl1vlmsNzQF9BcnK67yUFKwl1Fne92Q3M4GDD1fTJEcIFAZdc_1j6stGkXC2pvoff89Uz0VRJe3p9-4uaBS8lcSTgm4mt1Sjbe7H7GA8H9wym-mSLXUE40ZLta_jMEjrM05tlSjCsgndqD2mm161kBBOdDQnfUn3yrvg5SzTaqV_FD4Zv4lbWziNJSWVIRARp3LQ7R7uLMmEIVwzbd4mCeQFqdp23WUGx8hvSmtXLOz6cBif7PYEsbHQFKC0QTIrw5hq58716diG6HwxOHSvHYeIl6ds5Ynra0Frl_eGwwbQ";
const JWT: &str = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImZpeHR1cmUifQ.eyJpc3MiOiJodHRwczovL2F1dGgub3BlbmFpLmNvbSIsImF1ZCI6Im9haWFwcF9maXh0dXJlIiwiZXhwIjoyMDAwLCJpYXQiOjEwMDAsInN1YiI6InN5bnRoZXRpYy1zdWJqZWN0Iiwibm9uY2UiOiJleHBlY3RlZC1maXh0dXJlLW5vbmNlIn0.gDX6bKMk14zTwYmGdppW-RqBdi6NDCq9TsNdAcSItdaf8Ce4kNRHlMq62YYI8v1mO9VRNGxOxxU8LEFBNRTw1eCdYokzycaB9IQApQHU3uHey3fCRbPjZsDw7zdjPcS3_hyJ26GFs35RH60SNtdb8qa95gorE0Rwozwc4VaEyn_O3w8rXNM5xHOc1ofgHaLNBOzfffY_cFwUTtqcG1XaVUyeMQlid5pQu5Motk8G5IpVPwqlpmmocZV7LQDJUVV4pPFzd9RdB9oAscyRlaGtZA427iz80t4dRtPnEqOHXWBXr7t06Gwar258tW7ojkM3c9uaVJdSgiiuWaP-KFKXYA";
#[test]
fn signed_identity_is_bound_to_issuer_application_nonce_and_time() {
    let jwks =
        json!({"keys":[{"kid":"fixture","kty":"RSA","n":N,"e":"AQAB","use":"sig","alg":"RS256"}]});
    assert_eq!(
        verified_subject(JWT, &jwks, "oaiapp_fixture", "expected-fixture-nonce", 1100).as_deref(),
        Ok("synthetic-subject")
    );
    for (client, nonce, time) in [
        ("other", "expected-fixture-nonce", 1100),
        ("oaiapp_fixture", "other", 1100),
        ("oaiapp_fixture", "expected-fixture-nonce", 2000),
    ] {
        assert_eq!(
            verified_subject(JWT, &jwks, client, nonce, time),
            Err(Error::Identity)
        );
    }
    let mut changed = JWT.to_owned();
    let i = changed.rfind('.').unwrap() + 1;
    changed.replace_range(i..i + 1, if &changed[i..i + 1] == "A" { "B" } else { "A" });
    assert_eq!(
        verified_subject(
            &changed,
            &jwks,
            "oaiapp_fixture",
            "expected-fixture-nonce",
            1100
        ),
        Err(Error::Identity)
    );
}
