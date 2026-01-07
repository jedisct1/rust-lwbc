pub struct Simon64 {
    round_keys: [u32; 44],
}

impl Simon64 {
    const ROUNDS: usize = 44;
    const Z3: u64 = 0b11110000101100111001010001001000000111101001100011010111011011;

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
        const ROUND_CONSTANT: u32 = 0xFFFFFFFF ^ 3;

        self.round_keys[0] = key[0];
        self.round_keys[1] = key[1];
        self.round_keys[2] = key[2];
        self.round_keys[3] = key[3];

        for i in 4..Self::ROUNDS {
            let mut tmp = self.round_keys[i - 1].rotate_right(3);
            tmp ^= self.round_keys[i - 3];
            tmp ^= tmp.rotate_right(1);
            let z_bit = ((Self::Z3 >> ((i - 4) % 62)) & 1) as u32;
            self.round_keys[i] = ROUND_CONSTANT ^ z_bit ^ tmp ^ self.round_keys[i - 4];
        }
    }

    #[inline(always)]
    fn f(x: u32) -> u32 {
        (x.rotate_left(1) & x.rotate_left(8)) ^ x.rotate_left(2)
    }

    #[inline(always)]
    pub fn encrypt(&self, plaintext: [u32; 2]) -> [u32; 2] {
        let mut x = plaintext[0];
        let mut y = plaintext[1];

        for k in &self.round_keys {
            let tmp = x;
            x = y ^ Self::f(x) ^ k;
            y = tmp;
        }

        [x, y]
    }

    #[inline(always)]
    pub fn decrypt(&self, ciphertext: [u32; 2]) -> [u32; 2] {
        let mut x = ciphertext[0];
        let mut y = ciphertext[1];

        for k in self.round_keys.iter().rev() {
            let tmp = y;
            y = x ^ Self::f(y) ^ k;
            x = tmp;
        }

        [x, y]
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
        let plaintext = [0x20646e75, 0x656b696c];

        let cipher = Simon64::new(key);
        let ciphertext = cipher.encrypt(plaintext);
        let decrypted = cipher.decrypt(ciphertext);

        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn nsa_test_vector() {
        let key = [0x03020100, 0x0b0a0908, 0x13121110, 0x1b1a1918];
        let plaintext = [0x656b696c, 0x20646e75];
        let expected_ciphertext = [0x44c8fc20, 0xb9dfa07a];

        let cipher = Simon64::new(key);
        let ciphertext = cipher.encrypt(plaintext);

        assert_eq!(expected_ciphertext, ciphertext);
    }

    #[test]
    fn block_roundtrip() {
        let key = [0x03020100, 0x0b0a0908, 0x13121110, 0x1b1a1918];
        let plaintext_bytes = [0x75, 0x6e, 0x64, 0x20, 0x6c, 0x69, 0x6b, 0x65];

        let cipher = Simon64::new(key);
        let ciphertext_bytes = cipher.encrypt_block(plaintext_bytes);
        let decrypted_bytes = cipher.decrypt_block(ciphertext_bytes);

        assert_eq!(plaintext_bytes, decrypted_bytes);
    }
}
