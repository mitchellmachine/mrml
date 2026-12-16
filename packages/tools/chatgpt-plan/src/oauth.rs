use crate::{Error, Result};
use mrml_acme::{decode_base64url, encode_base64url};
use mrml_crypto::{Sha256, rsa_pkcs1_sha256_verify};
use mrml_json::{Value, parse};
use mrml_percent_encoding::{decode, encode};
use std::collections::BTreeMap;

pub const ISSUER: &str = "https://auth.openai.com";
pub const JWKS: &str = "https://auth.openai.com/.well-known/jwks.json";
pub const TOKEN: &str = "https://auth.openai.com/api/accounts/oauth/token";
pub const RESOURCE: &str = "https://api.openai.com/v1";
pub const SCOPES: &str =
    "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct";

pub fn b64(bytes: &[u8]) -> String {
    let mut dest = vec![0; (bytes.len() * 4).div_ceil(3)];
    encode_base64url(bytes, &mut dest)
        .expect("sized base64 buffer")
        .to_owned()
}
fn unb64(input: &str) -> Result<Vec<u8>> {
    let mut out = vec![0; input.len()];
    let n = decode_base64url(input, &mut out)
        .map_err(|_| Error::Identity)?
        .len();
    out.truncate(n);
    Ok(out)
}
pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    mrml_runtime::fill_random(&mut bytes).map_err(|_| Error::Random)?;
    Ok(bytes)
}
pub fn form(params: &[(&str, &str)]) -> String {
    params
        .iter()
        .map(|(k, v)| format!("{}={}", encode(k), encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}
pub struct Attempt {
    issued_client: Option<String>,
    state: String,
    pub nonce: String,
    verifier: String,
    pub redirect: String,
}
pub struct Grant {
    pub client: String,
    pub code: String,
}
impl Attempt {
    pub fn new(port: u16, issued_client: Option<&str>) -> Result<Self> {
        if issued_client.is_some_and(|id| !valid_client(id)) {
            return Err(Error::Identity);
        }
        Ok(Self {
            issued_client: issued_client.map(str::to_owned),
            state: b64(&random::<32>()?),
            nonce: b64(&random::<32>()?),
            verifier: b64(&random::<32>()?),
            redirect: format!("http://127.0.0.1:{port}/auth/callback"),
        })
    }
    #[cfg(test)]
    pub fn authorize(&self, host: &str) -> String {
        self.authorization_url(host, true)
    }
    pub fn authorization_url(&self, host: &str, reconsent: bool) -> String {
        let challenge = b64(&Sha256::digest(self.verifier.as_bytes()));
        let mut params = vec![
            (
                "client_id",
                self.issued_client
                    .as_deref()
                    .unwrap_or("dynamic_agent_client"),
            ),
            ("ext_agent_host_id", host),
            ("response_type", "code"),
            ("redirect_uri", self.redirect.as_str()),
            ("scope", SCOPES),
            ("resource", RESOURCE),
            ("state", &self.state),
            ("nonce", &self.nonce),
            ("code_challenge_method", "S256"),
            ("code_challenge", challenge.as_str()),
        ];
        if self.issued_client.is_none() {
            params.push(("agent_name_hint", "MRML ChatGPT Agent"))
        } else if reconsent {
            // This explicit recovery command asks the owner to review plan permission.
            params.push(("prompt", "consent"))
        }
        format!("{ISSUER}/api/accounts/authorize?{}", form(&params))
    }
    pub fn callback(&self, query: &str) -> Result<Grant> {
        let mut args = BTreeMap::new();
        for pair in query.split('&') {
            let (key, val) = pair.split_once('=').ok_or(Error::Callback)?;
            let key = decode(key).map_err(|_| Error::Callback)?.to_string();
            let val = decode(&val.replace('+', " "))
                .map_err(|_| Error::Callback)?
                .to_string();
            if args.insert(key, val).is_some() {
                return Err(Error::Callback);
            }
        }
        if args.get("state") != Some(&self.state) {
            return Err(Error::State);
        }
        if args.contains_key("error") {
            return Err(Error::Consent);
        }
        if args.get("iss").is_some_and(|s| s != ISSUER) {
            return Err(Error::Identity);
        }
        let client = match (&self.issued_client, args.remove("client_id")) {
            (Some(saved), Some(returned)) if &returned != saved => {
                return Err(Error::RegistrationMismatch);
            }
            (Some(saved), _) => saved.clone(),
            (None, Some(issued)) if valid_client(&issued) => issued,
            _ => return Err(Error::Callback),
        };
        let code = args
            .remove("code")
            .filter(|v| !v.is_empty() && v.len() <= 4096 && v.bytes().all(|b| b.is_ascii_graphic()))
            .ok_or(Error::Callback)?;
        Ok(Grant { client, code })
    }
    pub fn exchange(&self, grant: &Grant) -> String {
        form(&[
            ("grant_type", "authorization_code"),
            ("client_id", &grant.client),
            ("code", &grant.code),
            ("code_verifier", &self.verifier),
            ("redirect_uri", &self.redirect),
            ("resource", RESOURCE),
        ])
    }
}
pub fn valid_client(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && id != "dynamic_agent_client"
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}
pub fn field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(Error::Identity)
}
fn number(v: &Value, key: &str) -> Result<u64> {
    v.get(key).and_then(Value::as_u64).ok_or(Error::Identity)
}
fn segment(part: &str) -> Result<Value> {
    parse(std::str::from_utf8(&unb64(part)?).map_err(|_| Error::Identity)?)
        .map_err(|_| Error::Identity)
}
pub fn verified_subject(
    id_token: &str,
    keys: &Value,
    client: &str,
    nonce: &str,
    now: u64,
) -> Result<String> {
    let (signed, sig) = id_token.rsplit_once('.').ok_or(Error::Identity)?;
    let (hdr, payload) = signed.split_once('.').ok_or(Error::Identity)?;
    let header = segment(hdr)?;
    if field(&header, "alg")? != "RS256"
        || ["crit", "jwk", "jku", "x5u", "b64"]
            .iter()
            .any(|k| header.get(k).is_some())
    {
        return Err(Error::Identity);
    }
    let kid = field(&header, "kid")?;
    let mut matches = keys
        .get("keys")
        .and_then(Value::as_array)
        .ok_or(Error::Identity)?
        .iter()
        .filter(|k| k.get("kid").and_then(Value::as_str) == Some(kid));
    let key = matches.next().ok_or(Error::Identity)?;
    if matches.next().is_some()
        || field(key, "kty")? != "RSA"
        || [("use", "sig"), ("alg", "RS256")]
            .iter()
            .any(|(k, v)| key.get(k).is_some_and(|x| x.as_str() != Some(*v)))
    {
        return Err(Error::Identity);
    }
    if let Some(ops) = key.get("key_ops") {
        let list = ops.as_array().ok_or(Error::Identity)?;
        if !list.iter().any(|op| op.as_str() == Some("verify")) {
            return Err(Error::Identity);
        }
    }
    let n = unb64(field(key, "n")?)?;
    let e = unb64(field(key, "e")?)?;
    let sig = unb64(sig)?;
    if !(256..=512).contains(&n.len())
        || n[0] & 128 == 0
        || n.last().is_none_or(|v| v & 1 == 0)
        || sig.len() != n.len()
        || e != [1, 0, 1]
    {
        return Err(Error::Identity);
    }
    rsa_pkcs1_sha256_verify(&n, &e, signed.as_bytes(), &sig).map_err(|_| Error::Identity)?;
    let claims = segment(payload)?;
    let aud = claims.get("aud").ok_or(Error::Identity)?;
    let audience_ok = aud.as_str() == Some(client)
        || aud.as_array().is_some_and(|a| {
            a.iter().any(|v| v.as_str() == Some(client))
                && (a.len() == 1 || claims.get("azp").and_then(Value::as_str) == Some(client))
        });
    if !audience_ok
        || claims
            .get("azp")
            .is_some_and(|v| v.as_str() != Some(client))
        || field(&claims, "iss")? != ISSUER
        || field(&claims, "nonce")? != nonce
        || number(&claims, "exp")? <= now
        || number(&claims, "iat")? > now + 5
        || claims
            .get("nbf")
            .is_some_and(|x| x.as_u64().is_none_or(|n| n > now + 5))
    {
        return Err(Error::Identity);
    }
    let subject = field(&claims, "sub")?;
    if subject.len() > 255 || subject.chars().any(char::is_control) {
        return Err(Error::Identity);
    }
    Ok(subject.to_owned())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn challenge_and_grant_bind_to_loopback_and_issued_client() {
        let mut a = Attempt::new(49152, None).unwrap();
        a.verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".into();
        let url = a.authorize("urn:uuid:fixture");
        assert!(url.starts_with("https://auth.openai.com/api/accounts/authorize?"));
        assert!(url.contains("code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
        assert!(!url.contains(&a.verifier));
        let q = format!("code=abc%2Bdef&client_id=oaiapp_test&state={}", a.state);
        let g = a.callback(&q).unwrap();
        let exchange = a.exchange(&g);
        assert!(
            exchange.contains("code=abc%2Bdef")
                && exchange.contains("client_id=oaiapp_test")
                && !exchange.contains("dynamic_agent_client")
        );
        assert!(matches!(
            a.callback(&(q + "&state=x")),
            Err(Error::Callback)
        ));
        assert!(matches!(
            a.callback("error=access_denied&state=x"),
            Err(Error::State)
        ));
        assert!(matches!(
            a.callback(&format!("error=access_denied&state={}", a.state)),
            Err(Error::Consent)
        ));
    }
    #[test]
    fn reauthorization_uses_saved_client_and_fresh_proof_for_each_attempt() {
        let a = Attempt::new(40001, Some("oaiapp_fixture")).unwrap();
        let next = Attempt::new(40002, Some("oaiapp_fixture")).unwrap();
        assert_ne!(a.state, next.state);
        assert_ne!(a.verifier, next.verifier);
        assert_ne!(a.nonce, next.nonce);
        let url = a.authorize("urn:uuid:fixture");
        assert!(
            url.contains("client_id=oaiapp_fixture")
                && url.contains(&format!("scope={}", encode(SCOPES)))
        );
        assert!(
            !url.contains("dynamic_agent_client")
                && !url.contains("agent_name_hint")
                && !url.contains("id_token_hint")
        );
        let callback = format!("code=inert&state={}", a.state);
        for suffix in ["", "&client_id=oaiapp_fixture"] {
            let grant = a.callback(&(callback.clone() + suffix)).unwrap();
            assert_eq!(grant.client, "oaiapp_fixture");
            assert!(a.exchange(&grant).contains("client_id=oaiapp_fixture"));
        }
        assert!(matches!(
            a.callback(&(callback.clone() + "&client_id=swapped")),
            Err(Error::RegistrationMismatch)
        ));
        assert!(matches!(next.callback(&callback), Err(Error::State)));
    }
}
