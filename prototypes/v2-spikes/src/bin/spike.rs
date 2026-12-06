//! Spikes 1-3, Rust side. Usage: spike crypto | dns-live | dns-attester
use base64::{engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64U}, Engine};
use dnssec_prover::rr::{DnsKey, Name, RRSig, Txt, TxtBytes, DS, RR};
use dnssec_prover::ser::{parse_rr_stream, write_rr};
use dnssec_prover::validation::{verify_rr_stream, verify_rr_stream_with_anchors};
use ml_dsa::{EncodedVerifyingKey, KeyExport, Keypair, MlDsa44, Signature, SignatureEncoding, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

fn seed() -> ml_dsa::Seed {
    // The seed of the example in draft-westerbaan-dnssec-mldsa-04 section 6.
    let mut s = [0u8; 32];
    for (i, b) in s.iter_mut().enumerate() { *b = i as u8; }
    s.into()
}

fn rustcrypto_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(enc) = <&EncodedVerifyingKey<MlDsa44>>::try_from(pk) else { return false };
    let Ok(sig) = Signature::<MlDsa44>::try_from(sig) else { return false };
    VerifyingKey::<MlDsa44>::decode(enc).verify_with_context(msg, &[], &sig)
}

fn fips204_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use fips204::traits::{SerDes, Verifier};
    let (Ok(pk), Ok(sig)) = (<[u8; 1312]>::try_from(pk), <[u8; 2420]>::try_from(sig)) else { return false };
    let Ok(pk) = fips204::ml_dsa_44::PublicKey::try_from_bytes(pk) else { return false };
    pk.verify(msg, &sig, &[])
}

fn crypto() {
    let sk = SigningKey::<MlDsa44>::from_seed(&seed());
    let pk = sk.verifying_key().to_bytes().to_vec();

    // Known-answer check against the draft: key tag 59829, DS digest 812cb1a2…4bfa.
    let dnskey = DnsKey { name: Name::try_from("example.com.").unwrap(), flags: 257, protocol: 3, alg: 18, pubkey: pk.clone() };
    let ds = ds_for(&dnskey);
    println!("draft vector: key tag {} (want 59829), DS {}…{} (want 812cb1a2…4bfa)",
        dnskey.key_tag(), hex::encode(&ds.digest[..4]), hex::encode(&ds.digest[30..]));

    let msg = "eyJhbGciOiJNTC1EU0EtNDQiLCJ0eXAiOiJKV1QifQ.eyJzcGlrZSI6InJ1c3QifQ";
    let sig = sk.sign(msg.as_bytes()).to_bytes().to_vec();
    println!("rust sign (RustCrypto ml-dsa): pk {} bytes, sig {} bytes", pk.len(), sig.len());
    println!("  RustCrypto verifies: {}", rustcrypto_verify(&pk, msg.as_bytes(), &sig));
    println!("  fips204 verifies:    {}", fips204_verify(&pk, msg.as_bytes(), &sig));
    std::fs::write("out/rust.json", serde_json::json!({ "mldsa": { "pk": B64U.encode(&pk), "msg": msg, "sig": B64U.encode(&sig) } }).to_string()).unwrap();

    let node: serde_json::Value = serde_json::from_str(&std::fs::read_to_string("out/node.json").expect("run node gen first")).unwrap();
    let f = |a: &str, b: &str| B64U.decode(node[a][b].as_str().unwrap()).unwrap();
    let (npk, nsig, nmsg) = (f("mldsa", "pk"), f("mldsa", "sig"), node["mldsa"]["msg"].as_str().unwrap().as_bytes().to_vec());
    println!("node-signed ML-DSA-44 ({}):", node["node"]);
    println!("  RustCrypto verifies: {}", rustcrypto_verify(&npk, &nmsg, &nsig));
    println!("  fips204 verifies:    {}", fips204_verify(&npk, &nmsg, &nsig));
    let mut tampered = nmsg.clone(); tampered.push(b'x');
    println!("  both reject altered message: {}", !rustcrypto_verify(&npk, &tampered, &nsig) && !fips204_verify(&npk, &tampered, &nsig));

    // RSA-PSS from WebCrypto: bare modulus, e = 65537, SHA-256, salt 32.
    let (n, rsig, rmsg) = (f("rsa", "n"), f("rsa", "sig"), node["rsa"]["msg"].as_str().unwrap().as_bytes().to_vec());
    let key = ring::signature::RsaPublicKeyComponents { n: &n[..], e: &[1u8, 0, 1][..] };
    let ok = key.verify(&ring::signature::RSA_PSS_2048_8192_SHA256, &rmsg, &rsig).is_ok();
    let bad = key.verify(&ring::signature::RSA_PSS_2048_8192_SHA256, &tampered, &rsig).is_ok();
    println!("WebCrypto RSA-PSS 3072: modulus {} bytes (top bit set: {}), sig {} bytes", n.len(), n[0] & 0x80 != 0, rsig.len());
    println!("  ring verifies: {} | rejects altered message: {}", ok, !bad);
}

fn ds_for(k: &DnsKey) -> DS {
    // RFC 4034 5.1.4: SHA-256(owner name in wire form | DNSKEY RDATA).
    let mut h = Sha256::new();
    if k.name.as_str() == "." { h.update([0u8]); } else {
        for l in k.name.as_str().trim_end_matches('.').split('.') { h.update([l.len() as u8]); h.update(l.as_bytes()); }
        h.update([0u8]);
    }
    h.update(k.flags.to_be_bytes()); h.update([k.protocol, k.alg]); h.update(&k.pubkey);
    DS { name: k.name.clone(), key_tag: k.key_tag(), alg: k.alg, digest_type: 2, digest: h.finalize().to_vec() }
}

fn describe(rrs: &[RR]) {
    let mut algs = std::collections::BTreeMap::<u8, usize>::new();
    for rr in rrs { if let RR::RRSig(s) = rr { *algs.entry(s.alg).or_default() += 1; } }
    println!("  records: {}, RRSIG algorithms used (alg: count): {:?}", rrs.len(), algs);
}

fn dns_live() {
    let name = Name::try_from("valid.mldsa44.dnstest.dev.").unwrap();
    let (proof, _ttl) = dnssec_prover::query::build_a_proof("1.1.1.1:53".parse().unwrap(), &name).expect("build proof");
    let rrs = parse_rr_stream(&proof).expect("parse");
    println!("live proof for {}: {} bytes", name.as_str(), proof.len());
    describe(&rrs);
    match verify_rr_stream(&rrs) {
        Ok(v) => {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            println!("  VALID against the IANA root. window contains now: {}", v.valid_from <= now && now <= v.expires);
            for rr in v.resolve_name(&name) { println!("  {}", rr.json()); }
        }
        Err(e) => println!("  INVALID: {:?}", e),
    }
}

/// RFC 4034 3.1.8.1 signed data: RRSIG RDATA minus the signature, then the RRset.
fn sign_rrset(sk: &SigningKey<MlDsa44>, key: &DnsKey, rrs: &mut Vec<RR>, ty: u16, owner: &Name, now: u32) -> RRSig {
    let ttl = 300u32;
    let mut sig = RRSig { name: owner.clone(), ty, alg: 18, labels: owner.labels(), orig_ttl: ttl,
        expiration: now + 7 * 86400, inception: now - 3600, key_tag: key.key_tag(), key_name: key.name.clone(), signature: vec![] };
    let mut data = Vec::new();
    data.extend(ty.to_be_bytes()); data.push(18); data.push(sig.labels);
    data.extend(ttl.to_be_bytes()); data.extend(sig.expiration.to_be_bytes()); data.extend(sig.inception.to_be_bytes());
    data.extend(sig.key_tag.to_be_bytes()); data.push(0); // signer name "." in wire form
    rrs.sort();
    for rr in rrs.iter() {
        match rr { RR::Txt(r) => write_rr(r, ttl, &mut data), RR::DnsKey(r) => write_rr(r, ttl, &mut data), _ => unreachable!() }
    }
    sig.signature = sk.sign(&data).to_bytes().to_vec();
    sig
}

fn dns_attester() {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as u32;
    let sk = SigningKey::<MlDsa44>::from_seed(&seed());
    let root = Name::try_from(".").unwrap();
    let key = DnsKey { name: root.clone(), flags: 257, protocol: 3, alg: 18, pubkey: sk.verifying_key().to_bytes().to_vec() };
    let anchor = ds_for(&key);

    let node: serde_json::Value = serde_json::from_str(&std::fs::read_to_string("out/node.json").expect("run node gen first")).unwrap();
    let record = node["record"].as_str().unwrap();
    let owner = Name::try_from("_browserid.example.com.").unwrap();
    let txt = Txt { name: owner.clone(), data: TxtBytes::new(record.as_bytes()).unwrap() };

    let mut txts = vec![RR::Txt(txt)];
    let txt_sig = sign_rrset(&sk, &key, &mut txts, 16, &owner, now);
    let mut keys = vec![RR::DnsKey(key.clone())];
    let key_sig = sign_rrset(&sk, &key, &mut keys, 48, &root, now);

    let mut proof = Vec::new();
    if let RR::Txt(t) = &txts[0] { write_rr(t, 300, &mut proof); }
    write_rr(&txt_sig, 300, &mut proof);
    write_rr(&key, 300, &mut proof);
    write_rr(&key_sig, 300, &mut proof);

    println!("attester proof for {}: {} bytes ({} chars base64)", owner.as_str(), proof.len(), STANDARD.encode(&proof).len());
    let rrs = parse_rr_stream(&proof).expect("parse");
    describe(&rrs);
    match verify_rr_stream_with_anchors(&rrs, &[anchor.clone()]) {
        Ok(v) => {
            println!("  VALID against the attester anchor. window: {} days", (v.expires - v.valid_from) / 86400);
            for rr in v.resolve_name(&owner) { println!("  {}", rr.json()); }
        }
        Err(e) => println!("  INVALID against the attester anchor: {:?}", e),
    }
    println!("  against the IANA root (must fail): {:?}", verify_rr_stream(&rrs).map(|_| "VALID").unwrap_or("rejected"));
    let mut forged = proof.clone();
    let i = forged.windows(11).position(|w| w == b"v=browserid").unwrap();
    forged[i + 11] = b'9';
    let frrs = parse_rr_stream(&forged).unwrap();
    println!("  altered record (must fail): {:?}", verify_rr_stream_with_anchors(&frrs, &[anchor]).map(|_| "VALID").unwrap_or("rejected"));
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("crypto") => crypto(),
        Some("dns-live") => dns_live(),
        Some("dns-attester") => dns_attester(),
        _ => eprintln!("usage: spike crypto | dns-live | dns-attester"),
    }
}
