pub struct Speck32 {
    round_keys: [u16; 22],
}

impl Speck32 {
    const ROUNDS: usize = 22;
    const ALPHA: u32 = 7;
    const BETA: u32 = 2;

    pub fn new(key: [u16; 4]) -> Self {
        let mut cipher = Self {
            round_keys: [0; 22],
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
        let mut k = key[0];
        let mut l = [key[1], key[2], key[3]];

        self.round_keys[0] = k;

        let mut i = 0;
        while i + 3 <= Self::ROUNDS - 1 {
            l[0] = k.wrapping_add(l[0].rotate_right(Self::ALPHA)) ^ (i as u16);
            k = k.rotate_left(Self::BETA) ^ l[0];
            self.round_keys[i + 1] = k;

            l[1] = k.wrapping_add(l[1].rotate_right(Self::ALPHA)) ^ ((i + 1) as u16);
            k = k.rotate_left(Self::BETA) ^ l[1];
            self.round_keys[i + 2] = k;

            l[2] = k.wrapping_add(l[2].rotate_right(Self::ALPHA)) ^ ((i + 2) as u16);
            k = k.rotate_left(Self::BETA) ^ l[2];
            self.round_keys[i + 3] = k;

            i += 3;
        }
        while i < Self::ROUNDS - 1 {
            l[i % 3] = k.wrapping_add(l[i % 3].rotate_right(Self::ALPHA)) ^ (i as u16);
            k = k.rotate_left(Self::BETA) ^ l[i % 3];
            self.round_keys[i + 1] = k;
            i += 1;
        }
    }

    #[inline(always)]
    pub fn encrypt(&self, plaintext: [u16; 2]) -> [u16; 2] {
        let mut x = plaintext[0];
        let mut y = plaintext[1];

        for k in &self.round_keys {
            x = (x.rotate_right(Self::ALPHA).wrapping_add(y)) ^ k;
            y = y.rotate_left(Self::BETA) ^ x;
        }

        [x, y]
    }

    #[inline(always)]
    pub fn decrypt(&self, ciphertext: [u16; 2]) -> [u16; 2] {
        let mut x = ciphertext[0];
        let mut y = ciphertext[1];

        for k in self.round_keys.iter().rev() {
            y = (y ^ x).rotate_right(Self::BETA);
            x = ((x ^ k).wrapping_sub(y)).rotate_left(Self::ALPHA);
        }

        [x, y]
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

        let cipher = Speck32::new(key);
        let ciphertext = cipher.encrypt(plaintext);
        let decrypted = cipher.decrypt(ciphertext);

        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn block_roundtrip() {
        let key = [0x0100, 0x0908, 0x1110, 0x1918];
        let plaintext_bytes = [0x74, 0x65, 0x4c, 0x69];

        let cipher = Speck32::new(key);
        let ciphertext_bytes = cipher.encrypt_block(plaintext_bytes);
        let decrypted_bytes = cipher.decrypt_block(ciphertext_bytes);

        assert_eq!(plaintext_bytes, decrypted_bytes);
    }

    #[test]
    fn from_bytes_equivalence() {
        let key_words = [0x0100u16, 0x0908, 0x1110, 0x1918];
        let key_bytes = [0x00, 0x01, 0x08, 0x09, 0x10, 0x11, 0x18, 0x19];
        let plaintext = [0x6574, 0x694c];

        let cipher1 = Speck32::new(key_words);
        let cipher2 = Speck32::from_bytes(key_bytes);

        assert_eq!(cipher1.encrypt(plaintext), cipher2.encrypt(plaintext));
    }
}
