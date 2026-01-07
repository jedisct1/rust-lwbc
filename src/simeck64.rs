pub struct Simeck64 {
    round_keys: [u32; 44],
}

impl Simeck64 {
    const ROUNDS: usize = 44;
    const CONSTANT: u64 = 0x9A42BB1F9A42BB1F;

    pub fn new(key: [u32; 4]) -> Self {
        let mut cipher = Self {
            round_keys: [0; 44],
        };
        cipher.expand_key(key);
        cipher
    }

    pub fn from_bytes(key: [u8; 16]) -> Self {
        Self::new([
            u32::from_le_bytes(key[0..4].try_into().unwrap()),
            u32::from_le_bytes(key[4..8].try_into().unwrap()),
            u32::from_le_bytes(key[8..12].try_into().unwrap()),
            u32::from_le_bytes(key[12..16].try_into().unwrap()),
        ])
    }

    fn expand_key(&mut self, key: [u32; 4]) {
        self.round_keys[0] = key[0];
        self.round_keys[1] = key[1];
        self.round_keys[2] = key[2];
        self.round_keys[3] = key[3];

        for i in 4..Self::ROUNDS {
            let shift_amount = (i - 4) % 62;
            let c = ((Self::CONSTANT >> shift_amount) & 1) as u32;
            let t = (c ^ 0xfffffffc) ^ self.round_keys[i - 4];
            let tmp = self.round_keys[i - 1].rotate_left(5);
            self.round_keys[i] = t ^ tmp ^ self.round_keys[i - 3];
        }
    }

    #[inline(always)]
    fn f(x: u32) -> u32 {
        (x & x.rotate_left(5)) ^ x.rotate_left(1)
    }

    #[inline(always)]
    pub fn encrypt(&self, plaintext: [u32; 2]) -> [u32; 2] {
        let mut l = plaintext[0];
        let mut r = plaintext[1];

        for k in &self.round_keys {
            let tmp = l;
            l = r ^ Self::f(l) ^ k;
            r = tmp;
        }

        [l, r]
    }

    #[inline(always)]
    pub fn decrypt(&self, ciphertext: [u32; 2]) -> [u32; 2] {
        let mut l = ciphertext[0];
        let mut r = ciphertext[1];

        for k in self.round_keys.iter().rev() {
            let tmp = r;
            r = l ^ Self::f(r) ^ k;
            l = tmp;
        }

        [l, r]
    }

    #[inline]
    pub fn encrypt_block(&self, block: [u8; 8]) -> [u8; 8] {
        let plaintext = [
            u32::from_le_bytes(block[0..4].try_into().unwrap()),
            u32::from_le_bytes(block[4..8].try_into().unwrap()),
        ];
        let [c0, c1] = self.encrypt(plaintext);
        let mut out = [0u8; 8];
        out[0..4].copy_from_slice(&c0.to_le_bytes());
        out[4..8].copy_from_slice(&c1.to_le_bytes());
        out
    }

    #[inline]
    pub fn decrypt_block(&self, block: [u8; 8]) -> [u8; 8] {
        let ciphertext = [
            u32::from_le_bytes(block[0..4].try_into().unwrap()),
            u32::from_le_bytes(block[4..8].try_into().unwrap()),
        ];
        let [p0, p1] = self.decrypt(ciphertext);
        let mut out = [0u8; 8];
        out[0..4].copy_from_slice(&p0.to_le_bytes());
        out[4..8].copy_from_slice(&p1.to_le_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let key = [0x03020100, 0x0b0a0908, 0x13121110, 0x1b1a1918];
        let plaintext = [0x656b696c, 0x20646e75];

        let cipher = Simeck64::new(key);
        let ciphertext = cipher.encrypt(plaintext);
        let decrypted = cipher.decrypt(ciphertext);

        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn block_roundtrip() {
        let key = [0x03020100, 0x0b0a0908, 0x13121110, 0x1b1a1918];
        let plaintext_bytes = [0x75, 0x6e, 0x64, 0x20, 0x6c, 0x69, 0x6b, 0x65];

        let cipher = Simeck64::new(key);
        let ciphertext_bytes = cipher.encrypt_block(plaintext_bytes);
        let decrypted_bytes = cipher.decrypt_block(ciphertext_bytes);

        assert_eq!(plaintext_bytes, decrypted_bytes);
    }
}
