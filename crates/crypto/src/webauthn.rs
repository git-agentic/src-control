//! Signatures made by a security key through a browser (WebAuthn, ADR-0081).
//!
//! Such a key never signs bytes of our choice. It signs `authenticatorData || SHA-256(clientDataJSON)`,
//! and the caller's only say is the challenge inside the client data. This module checks the key's
//! half: the signature, the site it was made for and what the key says about the person. The caller
//! checks the client data.

use crate::{Error, Result};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};

const PREFIX: &str = "scl-webauthn-";
/// Site hash, flags and counter. Only a key's own extension data may follow.
const FIXED: usize = 37;

const TOUCHED: u8 = 0x01;
const PIN_ENTERED: u8 = 0x04;
/// The key may be copied to other devices, or has been.
const SYNCS: u8 = 0x08 | 0x10;
const NEW_CREDENTIAL: u8 = 0x40;
const EXTENSIONS: u8 = 0x80;

/// SHA-256, which a browser page can compute too.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The public half of a P-256 credential on a security key. Written as `scl-webauthn-` and the 65
/// bytes that end what a browser's `getPublicKey()` returns, in hex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApproverKey(VerifyingKey);

impl ApproverKey {
    /// Parse the written form. Each key has exactly one.
    pub fn from_key_string(s: &str) -> Result<Self> {
        let digits = s.strip_prefix(PREFIX).ok_or(Error::BadKey)?;
        let mut point = [0; 65];
        hex::decode_to_slice(digits, &mut point).map_err(|_| Error::BadKey)?;
        let key = Self(VerifyingKey::from_sec1_bytes(&point).map_err(|_| Error::BadKey)?);
        if key.to_key_string() != s {
            return Err(Error::BadKey);
        }
        Ok(key)
    }

    /// The written form.
    pub fn to_key_string(&self) -> String {
        format!("{PREFIX}{}", hex::encode(self.0.to_sec1_point(false)))
    }

    /// Whether this key signed these bytes, whatever they say.
    fn signed(&self, authenticator_data: &[u8], client_data: &[u8], signature: &[u8]) -> bool {
        let message = [authenticator_data, &sha256(client_data)].concat();
        Signature::from_der(signature).is_ok_and(|s| self.0.verify(&message, &s).is_ok())
    }

    /// Check an assertion made for `site` (the forge's host name) by a person who touched the key and
    /// entered its PIN, on a key that says it cannot be copied. Returns the key's signature
    /// counter, or why the assertion does not count. Whether the key is real hardware cannot be seen here.
    pub fn check(
        &self,
        site: &str,
        authenticator_data: &[u8],
        client_data: &[u8],
        signature: &[u8],
    ) -> std::result::Result<u32, &'static str> {
        let Some((fixed, rest)) = authenticator_data.split_at_checked(FIXED) else {
            return Err("has incomplete authenticator data");
        };
        let flags = fixed[32];
        if flags & NEW_CREDENTIAL != 0 || (flags & EXTENSIONS == 0) != rest.is_empty() {
            return Err("has unexpected authenticator data");
        }
        if fixed[..32] != sha256(site.as_bytes()) {
            return Err("was made for another site");
        }
        if flags & TOUCHED == 0 || flags & PIN_ENTERED == 0 {
            return Err("was made without a touch and a PIN");
        }
        if flags & SYNCS != 0 {
            return Err("was made with a key that can be copied to other devices");
        }
        if !self.signed(authenticator_data, client_data, signature) {
            return Err("has an invalid signature");
        }
        Ok(u32::from_be_bytes([
            fixed[33], fixed[34], fixed[35], fixed[36],
        ]))
    }
}

/// A key in software that signs like a security key, for tests and rehearsals. The forge cannot tell it
/// from hardware, so no released program contains it (`crates/cli/tests/architecture.rs`).
#[cfg(feature = "software-approver")]
pub struct SoftKey(p256::ecdsa::SigningKey);

#[cfg(feature = "software-approver")]
impl SoftKey {
    /// A new random key.
    pub fn generate() -> Self {
        loop {
            let seed = hex::decode(crate::random_hex(32)).expect("hex");
            if let Some(key) = Self::from_seed(&seed) {
                return key;
            }
        }
    }

    /// The key with these 32 secret bytes, if they are in range.
    pub fn from_seed(seed: &[u8]) -> Option<Self> {
        p256::ecdsa::SigningKey::from_slice(seed).ok().map(Self)
    }

    /// The half an administrator pins.
    pub fn public(&self) -> ApproverKey {
        ApproverKey(*self.0.verifying_key())
    }

    /// What a security key returns for `site`: its authenticator data and the signature.
    pub fn sign(
        &self,
        site: &str,
        flags: u8,
        counter: u32,
        client_data: &[u8],
    ) -> (Vec<u8>, Vec<u8>) {
        use p256::ecdsa::signature::Signer;
        let data = [
            &sha256(site.as_bytes())[..],
            &[flags],
            &counter.to_be_bytes(),
        ]
        .concat();
        let signature: Signature = self.0.sign(&[&data[..], &sha256(client_data)].concat());
        (data, signature.to_der().as_bytes().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Assertions published in WebAuthn Level 3, section 16 ("Test Vectors"): private key,
    /// authenticator data, client data and signature. Nothing here made them. The first
    /// signature has a high S, which security keys may produce and some libraries refuse.
    const PUBLISHED: [[&str; 4]; 2] = [
        [
            "6e68e7a58484a3264f66b77f5d6dc5bc36a47085b615c9727ab334e8c369c2ee",
            "bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b51900000000",
            "7b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a224f63446e55685158756c5455506f334a5558543049393770767a7a59425039745a63685879617630314167222c226f726967696e223a2268747470733a2f2f6578616d706c652e6f7267222c2263726f73734f726967696e223a66616c73657d",
            "3046022100f50a4e2e4409249c4a853ba361282f09841df4dd4547a13a87780218deffcd380221008480ac0f0b93538174f575bf11a1dd5d78c6e486013f937295ea13653e331e87",
        ],
        [
            "b4bbfa5d68e1693b6ef5a19a0e60ef7ee2cbcac81f7fec7006ac3a21e0c5116a",
            "bfabc37432958b063360d3ad6461c9c4735ae7f8edd46592a5e0f01452b2e4b50900000000",
            "7b2274797065223a22776562617574686e2e676574222c226368616c6c656e6765223a225248696843784e534e493352594d45314f7731476d3132786e726b634a5f6666707637546e2d4a71386773222c226f726967696e223a2268747470733a2f2f6578616d706c652e6f7267222c2263726f73734f726967696e223a66616c73652c22657874726144617461223a22636c69656e74446174614a534f4e206d617920626520657874656e6465642077697468206164646974696f6e616c206669656c647320696e20746865206675747572652c207375636820617320746869733a206754623533727a36456853576f6d58477a696d433151227d",
            "304402203310b9431903c401f1be2bdc8d23a4007682dbbddcf846994947b7f465daf84002204e94dd00047b316061b3b99772b7efd95994a83ef584b3b6b825ea3550251b66",
        ],
    ];

    fn published(i: usize) -> (ApproverKey, [Vec<u8>; 3]) {
        let [secret, rest @ ..] = PUBLISHED[i].map(|h| hex::decode(h).unwrap());
        let key = p256::ecdsa::SigningKey::from_slice(&secret).unwrap();
        (ApproverKey(*key.verifying_key()), rest)
    }

    #[test]
    fn signatures_published_by_the_standard_verify() {
        for i in 0..PUBLISHED.len() {
            let (key, [data, client, signature]) = published(i);
            assert!(key.signed(&data, &client, &signature), "vector {i}");
            assert!(!published(1 - i).0.signed(&data, &client, &signature));
            for part in 0..3 {
                let mut changed = [data.clone(), client.clone(), signature.clone()];
                *changed[part].last_mut().unwrap() ^= 1;
                let [d, c, s] = &changed;
                assert!(!key.signed(d, c, s), "vector {i}, part {part}");
            }
            // They were made without a PIN, on keys that can be copied.
            let why = key.check("example.org", &data, &client, &signature);
            assert_eq!(why, Err("was made without a touch and a PIN"));
        }
    }

    #[test]
    fn a_key_has_one_written_form() {
        let (key, _) = published(0);
        let text = key.to_key_string();
        assert_eq!(ApproverKey::from_key_string(&text).unwrap(), key);
        let off_curve = format!("{}00", &text[..text.len() - 2]);
        for bad in [
            "",
            PREFIX,
            &text[..text.len() - 2],
            &text.to_uppercase(),
            &text.replace(PREFIX, "scl-sig-"),
            &format!("{PREFIX}{}", text[PREFIX.len()..].to_uppercase()),
            &off_curve,
        ] {
            assert!(ApproverKey::from_key_string(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_a_touch_with_a_pin_on_a_key_that_stays_put_counts() {
        use p256::ecdsa::{signature::Signer, SigningKey};
        let secret = SigningKey::from_slice(&[7; 32]).unwrap();
        let key = ApproverKey(*secret.verifying_key());
        let make = |site: &str, flags: u8, extra: &[u8]| {
            let data = [&sha256(site.as_bytes())[..], &[flags, 0, 0, 1, 2], extra].concat();
            let s: Signature = secret.sign(&[&data[..], &sha256(b"client")].concat());
            (data, s.to_der().as_bytes().to_vec())
        };
        let check = |flags, extra: &[u8]| {
            let (data, signature) = make("forge.example", flags, extra);
            key.check("forge.example", &data, b"client", &signature)
        };
        assert_eq!(check(0x05, b""), Ok(258));
        assert_eq!(
            check(0x85, b"\xa0"),
            Ok(258),
            "extension data is signed too"
        );
        let refused = [
            (0x00, &b""[..], "touch"),
            (0x01, b"", "PIN"),
            (0x04, b"", "touch"),
            (0x0d, b"", "copied"),
            (0x1d, b"", "copied"),
            (0x15, b"", "copied"),
            (0x45, b"", "unexpected"),
            (0x05, b"\xa0", "unexpected"),
            (0x85, b"", "unexpected"),
        ];
        for (flags, extra, why) in refused {
            let got = check(flags, extra).unwrap_err();
            assert!(got.contains(why), "{flags:#x}: {got}");
        }
        let (data, signature) = make("other.example", 0x05, b"");
        let got = |d: &[u8], s: &[u8]| key.check("forge.example", d, b"client", s).unwrap_err();
        assert!(got(&data, &signature).contains("another site"));
        let (data, signature) = make("forge.example", 0x05, b"");
        assert!(got(&data[..36], &signature).contains("incomplete"));
        assert!(got(&data, &signature[1..]).contains("invalid signature"));
        // The counter is part of what is signed.
        let mut counted = data;
        counted[36] += 1;
        assert!(got(&counted, &signature).contains("invalid signature"));
    }
}
