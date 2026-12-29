//! Minimal ULID generation (Crockford base32, 48-bit ms timestamp + 80 random
//! bits) for episode identifiers. Lexicographically sortable by creation time.

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Generate a fresh ULID from the system clock and OS randomness.
pub fn ulid_now() -> Result<String, getrandom::Error> {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
        & ((1u64 << 48) - 1);
    let mut rand_bytes = [0u8; 10];
    getrandom::getrandom(&mut rand_bytes)?;
    let mut rand80: u128 = 0;
    for b in rand_bytes {
        rand80 = (rand80 << 8) | b as u128;
    }
    let value: u128 = ((ms as u128) << 80) | rand80;
    let mut out = String::with_capacity(26);
    for i in (0..26).rev() {
        let idx = ((value >> (i * 5)) & 0x1f) as usize;
        out.push(ALPHABET[idx] as char);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shape_and_uniqueness() {
        let a = ulid_now().unwrap();
        let b = ulid_now().unwrap();
        assert_eq!(a.len(), 26);
        assert!(a.bytes().all(|c| ALPHABET.contains(&c)));
        assert_ne!(a, b);
    }
}
