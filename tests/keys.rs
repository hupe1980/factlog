//! Message signatures: a service signs its own messages with the journal's key, and peers
//! verify them with factlog or any Ed25519 library.

use factlog::{Error, Fact, Journal, PublicKey, Reason, Signature, SigningKey};

/// ℓ, the order of the Ed25519 group, little-endian.
const L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

#[test]
fn a_message_signature_verifies_only_for_its_key_context_and_message() {
    let k = key(1);
    let public = k.public_key();
    let signature = k.sign("report.v1", b"load 0.42");
    assert!(public.verify("report.v1", b"load 0.42", &signature).is_ok());

    let refused = |context: &str, message: &[u8], public: PublicKey, signature: &Signature| {
        assert!(matches!(
            public.verify(context, message, signature),
            Err(Error::Signature)
        ));
    };
    refused("receipt.v1", b"load 0.42", public, &signature);
    refused("report.v1", b"load 0.43", public, &signature);
    refused("report.v1", b"load 0.42", key(2).public_key(), &signature);
    for bit in 0..512 {
        let mut bytes = signature.to_bytes();
        bytes[bit / 8] ^= 1 << (bit % 8);
        refused(
            "report.v1",
            b"load 0.42",
            public,
            &Signature::from_bytes(bytes),
        );
    }
}

#[test]
fn context_and_message_never_run_together() {
    let k = key(1);
    let signature = k.sign("a", b"bc");
    assert!(k.public_key().verify("ab", b"c", &signature).is_err());
    assert!(k.public_key().verify("", b"abc", &signature).is_err());

    let empty = k.sign("", b"");
    assert!(k.public_key().verify("", b"", &empty).is_ok());
    assert_ne!(empty, k.sign("", b"x"));
}

#[test]
fn verification_is_strict() {
    let k = key(1);
    let signature = k.sign("c", b"m").to_bytes();

    // S + ℓ: the same signature, encoded non-canonically.
    let mut malleated = signature;
    let mut carry = 0u16;
    for (i, l) in L.iter().enumerate() {
        let sum = u16::from(malleated[32 + i]) + u16::from(*l) + carry;
        malleated[32 + i] = sum.to_le_bytes()[0];
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    assert!(
        k.public_key()
            .verify("c", b"m", &Signature::from_bytes(malleated))
            .is_err()
    );

    let zero = PublicKey::from_bytes([0; 32]);
    assert!(
        zero.verify("c", b"m", &Signature::from_bytes([0; 64]))
            .is_err(),
        "a small-order key verifies nothing"
    );

    let not_a_point = (0..=255u8)
        .map(|n| [n; 32])
        .find(|b| ed25519_dalek::VerifyingKey::from_bytes(b).is_err())
        .unwrap();
    assert!(
        PublicKey::from_bytes(not_a_point)
            .verify("c", b"m", &Signature::from_bytes(signature))
            .is_err()
    );
}

#[test]
fn a_message_signature_is_no_head_signature() {
    let dir = tempfile::tempdir().unwrap();
    let k = key(1);
    let mut journal = Journal::options()
        .create(true)
        .sign_with(k.clone())
        .open(dir.path())
        .unwrap();
    let head = journal.append(Fact::new("k", b"a".to_vec())).unwrap();
    drop(journal);

    // The message a head signature signs, signed through `sign` instead.
    let mut message = b"factlog/v1/head\n".to_vec();
    message.extend_from_slice(&head.seq.to_be_bytes());
    message.extend_from_slice(head.digest.as_bytes());
    let forged = k.sign("", &message);

    let bytes = std::fs::read(dir.path().join("journal.jsonl")).unwrap();
    let text = String::from_utf8(bytes).unwrap();
    let at = text.find("\"sig\":\"").unwrap() + 7;
    let copy = format!("{}{forged}{}", &text[..at], &text[at + 128..]);
    match Journal::options().open_bytes(copy) {
        Err(Error::Broken { seq: 2, reason }) => assert_eq!(reason, Reason::Signature),
        other => panic!("{other:?}"),
    }
}

#[test]
fn keys_and_signatures_cross_to_other_ed25519_code() {
    let k = key(9);
    let public = k.public_key();
    assert_eq!(PublicKey::from_bytes(*public.as_bytes()), public);
    assert_eq!(public.to_string().parse::<PublicKey>().unwrap(), public);

    let signature = k.sign("report.v1", b"hello");
    assert_eq!(Signature::from_bytes(signature.to_bytes()), signature);
    assert_eq!(signature.to_string().len(), 128);
    assert_eq!(
        signature.to_string().parse::<Signature>().unwrap(),
        signature
    );
    let json = serde_json::to_string(&signature).unwrap();
    assert_eq!(json, format!("\"{signature}\""));
    assert_eq!(serde_json::from_str::<Signature>(&json).unwrap(), signature);
    for bad in [
        "",
        "00",
        &signature.to_string().to_uppercase(),
        &"g".repeat(128),
    ] {
        assert!(
            matches!(bad.parse::<Signature>(), Err(Error::Parse(_))),
            "{bad}"
        );
    }

    // A peer without factlog: the documented bytes, pure Ed25519.
    let mut signed = b"factlog/v1/sign\n".to_vec();
    signed.extend_from_slice(&9u64.to_be_bytes());
    signed.extend_from_slice(b"report.v1");
    signed.extend_from_slice(b"hello");
    let peer = ed25519_dalek::VerifyingKey::from_bytes(public.as_bytes()).unwrap();
    peer.verify_strict(
        &signed,
        &ed25519_dalek::Signature::from_bytes(signature.as_bytes()),
    )
    .unwrap();
}
