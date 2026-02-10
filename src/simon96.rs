const MASK: u64 = 0xFFFFFFFFFFFF;

#[inline(always)]
fn rotl48(x: u64, n: u32) -> u64 {
    ((x << n) | (x >> (48 - n))) & MASK
}

#[inline(always)]
fn rotr48(x: u64, n: u32) -> u64 {
    ((x >> n) | (x << (48 - n))) & MASK
}

pub struct Simon96 {
    round_keys: [u64; 54],
}

impl Simon96 {
    const ROUNDS: usize = 54;
    const Z3: u64 = 0b11110000101100111001010001001000000111101001100011010111011011;

    pub fn new(key: [u64; 3]) -> Self {
        let mut cipher = Self {
            round_keys: [0; 54],
        };
        cipher.expand_key(key);
        cipher
    }

    pub fn from_bytes(key: [u8; 18]) -> Self {
        Self::new([
            read_le48(&key[0..6]),
            read_le48(&key[6..12]),
            read_le48(&key[12..18]),
        ])
    }

    fn expand_key(&mut self, key: [u64; 3]) {
        const ROUND_CONSTANT: u64 = 0xFFFFFFFFFFFF ^ 3;

        self.round_keys[0] = key[0];
        self.round_keys[1] = key[1];
        self.round_keys[2] = key[2];

        for i in 3..Self::ROUNDS {
            let mut tmp = rotr48(self.round_keys[i - 1], 3);
            tmp ^= rotr48(tmp, 1);
            let z_bit = ((Self::Z3 >> ((i - 3) % 62)) & 1) as u64;
            self.round_keys[i] = (ROUND_CONSTANT ^ z_bit ^ tmp ^ self.round_keys[i - 3]) & MASK;
        }
    }

    #[inline(always)]
    fn f(x: u64) -> u64 {
        ((rotl48(x, 1) & rotl48(x, 8)) ^ rotl48(x, 2)) & MASK
    }

    #[inline(always)]
    pub fn encrypt(&self, plaintext: [u64; 2]) -> [u64; 2] {
        let mut x = plaintext[0];
        let mut y = plaintext[1];

        for k in &self.round_keys {
            let tmp = x;
            x = (y ^ Self::f(x) ^ k) & MASK;
            y = tmp;
        }

        [x, y]
    }

    #[inline(always)]
    pub fn decrypt(&self, ciphertext: [u64; 2]) -> [u64; 2] {
        let mut x = ciphertext[0];
        let mut y = ciphertext[1];

        for k in self.round_keys.iter().rev() {
            let tmp = y;
            y = (x ^ Self::f(y) ^ k) & MASK;
            x = tmp;
        }

        [x, y]
    }

    #[inline]
    pub fn encrypt_block(&self, block: [u8; 12]) -> [u8; 12] {
        let plaintext = [read_le48(&block[0..6]), read_le48(&block[6..12])];
        let [c0, c1] = self.encrypt(plaintext);
        let mut out = [0u8; 12];
        write_le48(&mut out[0..6], c0);
        write_le48(&mut out[6..12], c1);
        out
    }

    #[inline]
    pub fn decrypt_block(&self, block: [u8; 12]) -> [u8; 12] {
        let ciphertext = [read_le48(&block[0..6]), read_le48(&block[6..12])];
        let [p0, p1] = self.decrypt(ciphertext);
        let mut out = [0u8; 12];
        write_le48(&mut out[0..6], p0);
        write_le48(&mut out[6..12], p1);
        out
    }
}

#[inline(always)]
fn read_le48(bytes: &[u8]) -> u64 {
    bytes[0] as u64
        | ((bytes[1] as u64) << 8)
        | ((bytes[2] as u64) << 16)
        | ((bytes[3] as u64) << 24)
        | ((bytes[4] as u64) << 32)
        | ((bytes[5] as u64) << 40)
}

#[inline(always)]
fn write_le48(bytes: &mut [u8], val: u64) {
    bytes[0] = val as u8;
    bytes[1] = (val >> 8) as u8;
    bytes[2] = (val >> 16) as u8;
    bytes[3] = (val >> 24) as u8;
    bytes[4] = (val >> 32) as u8;
    bytes[5] = (val >> 40) as u8;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let key = [0x050403020100, 0x0d0c0b0a0908, 0x151413121110];
        let plaintext = [0x746168742074, 0x73756420666f];

        let cipher = Simon96::new(key);
        let ciphertext = cipher.encrypt(plaintext);
        let decrypted = cipher.decrypt(ciphertext);

        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn official_test_vector() {
        let key = [0x050403020100, 0x0d0c0b0a0908, 0x151413121110];
        let plaintext = [0x746168742074, 0x73756420666f];
        let expected = [0xecad1c6c451e, 0x3f59c5db1ae9];

        let cipher = Simon96::new(key);
        let ciphertext = cipher.encrypt(plaintext);

        assert_eq!(expected[0], ciphertext[0]);
        assert_eq!(expected[1], ciphertext[1]);

        let decrypted = cipher.decrypt(ciphertext);
        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn block_roundtrip() {
        let key = [0x050403020100, 0x0d0c0b0a0908, 0x151413121110];
        let plaintext_bytes = [0x74, 0x20, 0x74, 0x68, 0x61, 0x74, 0x6f, 0x66, 0x20, 0x64, 0x75, 0x73];

        let cipher = Simon96::new(key);
        let ciphertext_bytes = cipher.encrypt_block(plaintext_bytes);
        let decrypted_bytes = cipher.decrypt_block(ciphertext_bytes);

        assert_eq!(plaintext_bytes, decrypted_bytes);
    }

    #[test]
    fn from_bytes_equivalence() {
        let key_bytes = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x10, 0x11,
            0x12, 0x13, 0x14, 0x15,
        ];
        let key_words = [0x050403020100, 0x0d0c0b0a0908, 0x151413121110];
        let plaintext = [0x746168742074, 0x73756420666f];

        let cipher1 = Simon96::new(key_words);
        let cipher2 = Simon96::from_bytes(key_bytes);

        assert_eq!(cipher1.encrypt(plaintext), cipher2.encrypt(plaintext));
    }
}
