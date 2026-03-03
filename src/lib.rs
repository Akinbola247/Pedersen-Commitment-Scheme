//commit to secret value m by publishing C = m·G + r·H, where r is a random blinding factor. done over Ristretto255 prime-order group.
use curve25519_dalek::{
    ristretto::RistrettoPoint,
    scalar::Scalar,
};
use rand::RngCore;
use sha2::{Digest, Sha512};


/// Contains two independent generators `g` and `h` over Ristretto255. no one knows `log_g(h)`i.e. the discrete logarithm of `h` with respect to `g`.
pub struct PedersenParams {
    /// The primary base generator `G` (the standard Ristretto255 basepoint).
    pub g: RistrettoPoint,
    /// The secondary generator `H`, derived via hash-to-curve from a
    pub h: RistrettoPoint,
}


pub struct Commitment {
    /// The elliptic curve point representing the commitment `C = m·G + r·H`.
    pub point: RistrettoPoint,
}

pub struct Opening {
    /// The secret value `m` that was committed to.
    pub value: Scalar,
    /// The random blinding factor `r` used when creating the commitment.
    pub randomness: Scalar,
}



impl PedersenParams {

    pub fn new() -> Self {
        let g = curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
        // Derive H via hash-to-curve. We hash a domain-separation string to
        let hash: [u8; 64] = Sha512::digest(b"pedersen-commitment-h-generator-v1")
            .into();
        let h = RistrettoPoint::from_uniform_bytes(&hash);

        PedersenParams { g, h }
    }

    /// Commits to `value` using a freshly sampled random blinding factor.
    pub fn commit(&self, value: Scalar, rng: &mut impl RngCore) -> (Commitment, Opening) {
        let mut randomness_bytes = [0u8; 64];
        rng.fill_bytes(&mut randomness_bytes);
        let randomness = Scalar::from_bytes_mod_order_wide(&randomness_bytes);

        let commitment = self.commit_with_randomness(value, randomness);
        let opening = Opening { value, randomness };

        (commitment, opening)
    }

    /// Commits to `value` using a specific `randomness` scalar.
    pub fn commit_with_randomness(&self, value: Scalar, randomness: Scalar) -> Commitment {
        // C = m·G + r·H
        let point = value * self.g + randomness * self.h;
        Commitment { point }
    }

    /// Verifies that `opening` is a valid opening for `commitment`.
    pub fn verify(&self, commitment: &Commitment, opening: &Opening) -> bool {
        let expected = self.commit_with_randomness(opening.value, opening.randomness);
        expected.point == commitment.point
    }
}

impl Default for PedersenParams {
    fn default() -> Self {
        Self::new()
    }
}



impl Commitment {
    /// This follows from the linearity of the commitment:
    /// `(m1·G + r1·H) + (m2·G + r2·H) = (m1+m2)·G + (r1+r2)·H`
    pub fn add(&self, other: &Commitment) -> Commitment {
        Commitment {
            point: self.point + other.point,
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    /// Helper: convert a u64 to a Scalar.
    fn scalar(n: u64) -> Scalar {
        Scalar::from(n)
    }

    /// A valid commitment must verify correctly with its own opening.
    #[test]
    fn test_commit_and_verify() {
        let params = PedersenParams::new();
        let (commitment, opening) = params.commit(scalar(42), &mut OsRng);

        assert!(
            params.verify(&commitment, &opening),
            "A fresh commitment should verify correctly"
        );
    }

    /// Verification must fail when the value in the opening is wrong.
    #[test]
    fn test_wrong_value_fails() {
        let params = PedersenParams::new();
        let (commitment, opening) = params.commit(scalar(42), &mut OsRng);

        let bad_opening = Opening {
            value: scalar(99),           // wrong value
            randomness: opening.randomness,
        };

        assert!(
            !params.verify(&commitment, &bad_opening),
            "Verification must fail when the value is incorrect"
        );
    }

    /// Verification must fail when the randomness in the opening is wrong.
    #[test]
    fn test_wrong_randomness_fails() {
        let params = PedersenParams::new();
        let (commitment, opening) = params.commit(scalar(42), &mut OsRng);

        let bad_opening = Opening {
            value: opening.value,
            randomness: scalar(0),       // wrong randomness
        };

        assert!(
            !params.verify(&commitment, &bad_opening),
            "Verification must fail when the randomness is incorrect"
        );
    }

    /// Committing to the same value twice should produce different commitments
    /// because each call samples a fresh random blinding factor.
    #[test]
    fn test_hiding() {
        let params = PedersenParams::new();
        let (commitment_a, _) = params.commit(scalar(42), &mut OsRng);
        let (commitment_b, _) = params.commit(scalar(42), &mut OsRng);

        assert_ne!(
            commitment_a.point, commitment_b.point,
            "Two commitments to the same value must differ (hiding property)"
        );
    }

    /// Commit(a) + Commit(b) must verify as Commit(a+b, ra+rb).
    #[test]
    fn test_homomorphic_addition() {
        let params = PedersenParams::new();

        let (commitment_a, opening_a) = params.commit(scalar(10), &mut OsRng);
        let (commitment_b, opening_b) = params.commit(scalar(32), &mut OsRng);

        // Homomorphically combine commitments
        let combined_commitment = commitment_a.add(&commitment_b);

        // The combined opening is the sum of individual openings
        let combined_opening = Opening {
            value: opening_a.value + opening_b.value,
            randomness: opening_a.randomness + opening_b.randomness,
        };

        assert!(
            params.verify(&combined_commitment, &combined_opening),
            "Homomorphic addition: Commit(10) + Commit(32) must verify as Commit(42)"
        );

        // Also sanity-check the combined value equals 42
        assert_eq!(
            combined_opening.value,
            scalar(42),
            "Combined value must equal 10 + 32 = 42"
        );
    }

    /// Committing to zero must still produce a valid, verifiable commitment.
    #[test]
    fn test_commit_to_zero() {
        let params = PedersenParams::new();
        let (commitment, opening) = params.commit(scalar(0), &mut OsRng);

        assert_eq!(opening.value, scalar(0), "Committed value must be zero");
        assert!(
            params.verify(&commitment, &opening),
            "A commitment to zero must verify correctly"
        );
    }

    /// commit_with_randomness must be deterministic: same inputs → same output.
    #[test]
    fn test_deterministic_commit() {
        let params = PedersenParams::new();
        let value = scalar(7);
        let randomness = scalar(12345);

        let c1 = params.commit_with_randomness(value, randomness);
        let c2 = params.commit_with_randomness(value, randomness);

        assert_eq!(
            c1.point, c2.point,
            "commit_with_randomness must be deterministic"
        );
    }
}