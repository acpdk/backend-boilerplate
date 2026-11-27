use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA384_ASN1, ECDSA_P384_SHA256_ASN1, ECDSA_P384_SHA384_ASN1,
    UnparsedPublicKey, VerificationAlgorithm,
};
use serde_cbor_2::Value;
use sha2::{Digest, Sha256};
use x509_parser::{
    certificate::X509Certificate,
    oid_registry::Oid,
    pem::parse_x509_pem,
    prelude::{ASN1Time, FromDer},
};

const ROOT: &str = include_str!("apple_app_attestation_root_ca.pem");
const FORMAT: &str = "apple-appattest";
const NONCE_OID: &[u64] = &[1, 2, 840, 113_635, 100, 8, 2];
const ECDSA_SHA256: &[u64] = &[1, 2, 840, 10045, 4, 3, 2];
const ECDSA_SHA384: &[u64] = &[1, 2, 840, 10045, 4, 3, 3];
const P256_POINT: usize = 65;
const P384_POINT: usize = 97;
const NONCE_PREFIX: [u8; 6] = [0x30, 0x24, 0xa1, 0x22, 0x04, 0x20];
const PRODUCTION: &[u8; 16] = b"appattest\0\0\0\0\0\0\0";
const DEVELOPMENT: &[u8; 16] = b"appattestdevelop";

#[derive(Debug)]
pub(crate) struct AppAttest {
    app_ids: Vec<[u8; 32]>,
    development: bool,
    root: Vec<u8>,
}

impl AppAttest {
    pub fn new(app_ids: &[String], development: bool) -> Option<Self> {
        let root = parse_x509_pem(ROOT.as_bytes()).ok()?.1.contents;
        let app_ids = app_ids.iter().map(|id| Sha256::digest(id.as_bytes()).into()).collect();
        Some(Self { app_ids, development, root })
    }

    pub fn verify(&self, attestation: &[u8], challenge: &str, now: i64) -> bool {
        self.check(attestation, challenge, now).is_some()
    }

    fn check(&self, attestation: &[u8], challenge: &str, now: i64) -> Option<()> {
        let object = Statement::parse(attestation)?;
        let (_, leaf) = X509Certificate::from_der(&object.leaf).ok()?;
        let (_, intermediate) = X509Certificate::from_der(&object.intermediate).ok()?;
        let (_, root) = X509Certificate::from_der(&self.root).ok()?;
        let at = ASN1Time::from_timestamp(now).ok()?;
        let valid = [&leaf, &intermediate, &root].iter().all(|cert| cert.validity().is_valid_at(at));
        let signed = signed_by(&leaf, &intermediate) && signed_by(&intermediate, &root);
        let client_hash = Sha256::digest(challenge.as_bytes());
        let nonce = Sha256::new().chain_update(&object.auth_data).chain_update(client_hash).finalize();
        let oid = Oid::from(NONCE_OID).ok()?;
        let extension = leaf.extensions().iter().find(|extension| extension.oid == oid)?;
        let expected: Vec<u8> = NONCE_PREFIX.iter().chain(nonce.iter()).copied().collect();
        let key_id: [u8; 32] = Sha256::digest(leaf.public_key().subject_public_key.data.as_ref()).into();
        let data = AuthData::parse(&object.auth_data)?;
        let environment = data.aaguid == PRODUCTION || (self.development && data.aaguid == DEVELOPMENT);
        (valid
            && signed
            && extension.value == expected.as_slice()
            && self.app_ids.contains(&data.rp_id_hash)
            && data.counter == 0
            && environment
            && data.credential_id == key_id)
            .then_some(())
    }
}

fn signed_by(cert: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> bool {
    let key = issuer.public_key().subject_public_key.data.as_ref();
    let hash = &cert.signature_algorithm.algorithm;
    let sha256 = Oid::from(ECDSA_SHA256).is_ok_and(|oid| *hash == oid);
    let sha384 = Oid::from(ECDSA_SHA384).is_ok_and(|oid| *hash == oid);
    let algorithm: &'static dyn VerificationAlgorithm = match (key.len(), sha256, sha384) {
        (P256_POINT, true, _) => &ECDSA_P256_SHA256_ASN1,
        (P256_POINT, _, true) => &ECDSA_P256_SHA384_ASN1,
        (P384_POINT, true, _) => &ECDSA_P384_SHA256_ASN1,
        (P384_POINT, _, true) => &ECDSA_P384_SHA384_ASN1,
        _ => return false,
    };
    cert.issuer() == issuer.subject()
        && UnparsedPublicKey::new(algorithm, key)
            .verify(cert.tbs_certificate.as_ref(), cert.signature_value.data.as_ref())
            .is_ok()
}

struct Statement {
    leaf: Vec<u8>,
    intermediate: Vec<u8>,
    auth_data: Vec<u8>,
}

impl Statement {
    fn parse(bytes: &[u8]) -> Option<Self> {
        let Value::Map(object) = serde_cbor_2::from_slice(bytes).ok()? else {
            return None;
        };
        let field = |name: &str| object.get(&Value::Text(name.to_owned()));
        if field("fmt")? != &Value::Text(FORMAT.to_owned()) {
            return None;
        }
        let Value::Map(statement) = field("attStmt")? else {
            return None;
        };
        let Value::Array(chain) = statement.get(&Value::Text("x5c".to_owned()))? else {
            return None;
        };
        let [Value::Bytes(leaf), Value::Bytes(intermediate)] = chain.as_slice() else {
            return None;
        };
        let Value::Bytes(auth_data) = field("authData")? else {
            return None;
        };
        Some(Self { leaf: leaf.clone(), intermediate: intermediate.clone(), auth_data: auth_data.clone() })
    }
}

struct AuthData<'a> {
    rp_id_hash: [u8; 32],
    counter: u32,
    aaguid: &'a [u8],
    credential_id: &'a [u8],
}

impl<'a> AuthData<'a> {
    fn parse(bytes: &'a [u8]) -> Option<Self> {
        let rp_id_hash = bytes.get(..32)?.try_into().ok()?;
        let counter = u32::from_be_bytes(bytes.get(33..37)?.try_into().ok()?);
        let aaguid = bytes.get(37..53)?;
        let length = usize::from(u16::from_be_bytes(bytes.get(53..55)?.try_into().ok()?));
        let credential_id = bytes.get(55..55 + length)?;
        Some(Self { rp_id_hash, counter, aaguid, credential_id })
    }
}

#[cfg(test)]
mod tests {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::Value as Json;

    use super::*;

    const APP_ID: &str = "6MURL8TA57.de.vincent-haupert.apple-appattest-poc";
    const ATTESTED_AT: i64 = 1_611_404_013;

    fn sample() -> (Vec<u8>, String) {
        let fixture: Json = serde_json::from_str(include_str!("../tests/fixtures/app-attest.json")).unwrap();
        let attestation = STANDARD.decode(fixture["attestation"].as_str().unwrap()).unwrap();
        (attestation, fixture["client_data"].as_str().unwrap().to_owned())
    }

    fn verifier(app_id: &str, development: bool) -> AppAttest {
        AppAttest::new(&[app_id.to_owned()], development).unwrap()
    }

    #[test]
    fn accepts_a_genuine_attestation_for_the_challenge() {
        let (attestation, challenge) = sample();
        assert!(verifier(APP_ID, true).verify(&attestation, &challenge, ATTESTED_AT));
    }

    #[test]
    fn rejects_another_challenge_app_environment_or_time() {
        let (attestation, challenge) = sample();
        assert!(!verifier(APP_ID, true).verify(&attestation, "another challenge", ATTESTED_AT));
        assert!(!verifier("6MURL8TA57.com.example.other", true).verify(
            &attestation,
            &challenge,
            ATTESTED_AT
        ));
        assert!(!verifier(APP_ID, false).verify(&attestation, &challenge, ATTESTED_AT));
        assert!(!verifier(APP_ID, true).verify(&attestation, &challenge, ATTESTED_AT + 7 * 86_400));
    }

    #[test]
    fn certificates_must_be_signed_by_their_issuer() {
        let (attestation, _) = sample();
        let statement = Statement::parse(&attestation).unwrap();
        let (_, leaf) = X509Certificate::from_der(&statement.leaf).unwrap();
        let (_, intermediate) = X509Certificate::from_der(&statement.intermediate).unwrap();
        let root_der = parse_x509_pem(ROOT.as_bytes()).unwrap().1.contents;
        let (_, root) = X509Certificate::from_der(&root_der).unwrap();
        assert!(signed_by(&leaf, &intermediate));
        assert!(signed_by(&intermediate, &root));
        assert!(!signed_by(&leaf, &root));
        assert!(!signed_by(&intermediate, &leaf));
    }

    #[test]
    fn rejects_a_tampered_attestation() {
        let (mut attestation, challenge) = sample();
        let last = attestation.len() - 40;
        attestation[last] ^= 1;
        assert!(!verifier(APP_ID, true).verify(&attestation, &challenge, ATTESTED_AT));
        assert!(!verifier(APP_ID, true).verify(b"not cbor", &challenge, ATTESTED_AT));
    }
}
