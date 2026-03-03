use perdersencommitment::{Opening, PedersenParams};
use curve25519_dalek::scalar::Scalar;
use rand::rngs::OsRng;

fn main() {
    let params = PedersenParams::new();

    // ── Commit to the value 42 ────────────────────────────────────────────
    let value = Scalar::from(42u64);
    let (commitment, opening) = params.commit(value, &mut OsRng);

    println!("=== Pedersen Commitment ===\n");
    println!("Committed value : 42");

    // RistrettoPoint must be compressed to get a printable byte representation
    let compressed = commitment.point.compress();
    println!("Commitment point: {}", hex::encode(compressed.as_bytes()));
    println!("Blinding factor : {:?}\n", opening.randomness.as_bytes());

    // ── Verify the correct opening ────────────────────────────────────────
    let valid = params.verify(&commitment, &opening);
    println!("Verify (correct opening) : {}", valid);

    // ── Attempt verification with a wrong value ───────────────────────────
    let bad_opening = Opening {
        value: Scalar::from(99u64),
        randomness: opening.randomness,
    };
    let invalid = params.verify(&commitment, &bad_opening);
    println!("Verify (wrong value 99)  : {}", invalid);

    // ── Homomorphic addition demo ─────────────────────────────────────────
    println!("\n=== Homomorphic Addition ===\n");

    let (c10, o10) = params.commit(Scalar::from(10u64), &mut OsRng);
    let (c32, o32) = params.commit(Scalar::from(32u64), &mut OsRng);

    let combined_commitment = c10.add(&c32);
    let combined_opening = Opening {
        value: o10.value + o32.value,
        randomness: o10.randomness + o32.randomness,
    };

    let homo_valid = params.verify(&combined_commitment, &combined_opening);
    println!("Commit(10) + Commit(32) verifies as Commit(42): {}", homo_valid);
}