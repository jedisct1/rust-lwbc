pub struct Simeck32 {
    round_keys: [u16; 32],
}

impl Simeck32 {
    const ROUNDS: usize = 32;
    const CONSTANT: u32 = 0x9A42BB1F;

    pub fn new(key: [u16; 4]) -> Self {
        let mut cipher = Self {
            round_keys: [0; 32],
        };
        cipher.expand_key(key);
        cipher
    }

    pub fn from_bytes(key: [u8; 8]) -> Self {
        Self::new([
            u16::from_le_bytes(key[0..2].try_into().unwrap()),
            u16::from_le_bytes(key[2..4].try_into().unwrap()),
            u16::from_le_bytes(key[4..6].try_into().unwrap()),
            u16::from_le_bytes(key[6..8].try_into().unwrap()),
        ])
    }

    fn expand_key(&mut self, key: [u16; 4]) {
        self.round_keys[0] = key[0];
        self.round_keys[1] = key[1];
        self.round_keys[2] = key[2];
        self.round_keys[3] = key[3];

        for i in 4..Self::ROUNDS {
            let shift_amount = (i - 4) % 31;
            let c = ((Self::CONSTANT >> shift_amount) & 1) as u16;
            let t = (c ^ 0xfffc) ^ self.round_keys[i - 4];
            let tmp = self.round_keys[i - 1].rotate_left(5);
            self.round_keys[i] = t ^ tmp ^ self.round_keys[i - 3];
        }
    }

    #[inline(always)]
    fn f(x: u16) -> u16 {
        (x & x.rotate_left(5)) ^ x.rotate_left(1)
    }

    #[inline(always)]
    pub fn encrypt(&self, plaintext: [u16; 2]) -> [u16; 2] {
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
    pub fn decrypt(&self, ciphertext: [u16; 2]) -> [u16; 2] {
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
    pub fn encrypt_block(&self, block: [u8; 4]) -> [u8; 4] {
        let plaintext = [
            u16::from_le_bytes(block[0..2].try_into().unwrap()),
            u16::from_le_bytes(block[2..4].try_into().unwrap()),
        ];
        let [c0, c1] = self.encrypt(plaintext);
        let mut out = [0u8; 4];
        out[0..2].copy_from_slice(&c0.to_le_bytes());
        out[2..4].copy_from_slice(&c1.to_le_bytes());
        out
    }

    #[inline]
    pub fn decrypt_block(&self, block: [u8; 4]) -> [u8; 4] {
        let ciphertext = [
            u16::from_le_bytes(block[0..2].try_into().unwrap()),
            u16::from_le_bytes(block[2..4].try_into().unwrap()),
        ];
        let [p0, p1] = self.decrypt(ciphertext);
        let mut out = [0u8; 4];
        out[0..2].copy_from_slice(&p0.to_le_bytes());
        out[2..4].copy_from_slice(&p1.to_le_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let key = [0x0100, 0x0908, 0x1110, 0x1918];
        let plaintext = [0x6574, 0x694c];

        let cipher = Simeck32::new(key);
        let ciphertext = cipher.encrypt(plaintext);
        let decrypted = cipher.decrypt(ciphertext);

        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn block_roundtrip() {
        let key = [0x0100, 0x0908, 0x1110, 0x1918];
        let plaintext_bytes = [0x74, 0x65, 0x4c, 0x69];

        let cipher = Simeck32::new(key);
        let ciphertext_bytes = cipher.encrypt_block(plaintext_bytes);
        let decrypted_bytes = cipher.decrypt_block(ciphertext_bytes);

        assert_eq!(plaintext_bytes, decrypted_bytes);
    }
}
