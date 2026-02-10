const MASK: u32 = 0xFFFFFF;

#[inline(always)]
fn rotl24(x: u32, n: u32) -> u32 {
    ((x << n) | (x >> (24 - n))) & MASK
}

#[inline(always)]
fn rotr24(x: u32, n: u32) -> u32 {
    ((x >> n) | (x << (24 - n))) & MASK
}

pub struct Simon48 {
    round_keys: [u32; 36],
}

impl Simon48 {
    const ROUNDS: usize = 36;
    const Z1: u64 = 0b01011010000110010011111011100010101101000011001001111101110001;

    pub fn new(key: [u32; 4]) -> Self {
        let mut cipher = Self {
            round_keys: [0; 36],
        };
        cipher.expand_key(key);
        cipher
    }

    pub fn from_bytes(key: [u8; 12]) -> Self {
        Self::new([
            read_le24(&key[0..3]),
            read_le24(&key[3..6]),
            read_le24(&key[6..9]),
            read_le24(&key[9..12]),
        ])
    }

    fn expand_key(&mut self, key: [u32; 4]) {
        const ROUND_CONSTANT: u32 = 0xFFFFFF ^ 3;

        self.round_keys[0] = key[0];
        self.round_keys[1] = key[1];
        self.round_keys[2] = key[2];
        self.round_keys[3] = key[3];

        for i in 4..Self::ROUNDS {
            let mut tmp = rotr24(self.round_keys[i - 1], 3);
            tmp ^= self.round_keys[i - 3];
            tmp ^= rotr24(tmp, 1);
            let z_bit = ((Self::Z1 >> ((i - 4) % 62)) & 1) as u32;
            self.round_keys[i] = (ROUND_CONSTANT ^ z_bit ^ tmp ^ self.round_keys[i - 4]) & MASK;
        }
    }

    #[inline(always)]
    fn f(x: u32) -> u32 {
        ((rotl24(x, 1) & rotl24(x, 8)) ^ rotl24(x, 2)) & MASK
    }

    #[inline(always)]
    pub fn encrypt(&self, plaintext: [u32; 2]) -> [u32; 2] {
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
    pub fn decrypt(&self, ciphertext: [u32; 2]) -> [u32; 2] {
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
    pub fn encrypt_block(&self, block: [u8; 6]) -> [u8; 6] {
        let plaintext = [read_le24(&block[0..3]), read_le24(&block[3..6])];
        let [c0, c1] = self.encrypt(plaintext);
        let mut out = [0u8; 6];
        write_le24(&mut out[0..3], c0);
        write_le24(&mut out[3..6], c1);
        out
    }

    #[inline]
    pub fn decrypt_block(&self, block: [u8; 6]) -> [u8; 6] {
        let ciphertext = [read_le24(&block[0..3]), read_le24(&block[3..6])];
        let [p0, p1] = self.decrypt(ciphertext);
        let mut out = [0u8; 6];
        write_le24(&mut out[0..3], p0);
        write_le24(&mut out[3..6], p1);
        out
    }
}

#[inline(always)]
fn read_le24(bytes: &[u8]) -> u32 {
    bytes[0] as u32 | ((bytes[1] as u32) << 8) | ((bytes[2] as u32) << 16)
}

#[inline(always)]
fn write_le24(bytes: &mut [u8], val: u32) {
    bytes[0] = val as u8;
    bytes[1] = (val >> 8) as u8;
    bytes[2] = (val >> 16) as u8;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let key = [0x020100, 0x0a0908, 0x121110, 0x1a1918];
        let plaintext = [0x726963, 0x20646e];

        let cipher = Simon48::new(key);
        let ciphertext = cipher.encrypt(plaintext);
        let decrypted = cipher.decrypt(ciphertext);

        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn official_test_vector() {
        let key = [0x020100, 0x0a0908, 0x121110, 0x1a1918];
        let plaintext = [0x726963, 0x20646e];
        let expected = [0x6e06a5, 0xacf156];

        let cipher = Simon48::new(key);
        let ciphertext = cipher.encrypt(plaintext);

        assert_eq!(expected[0], ciphertext[0]);
        assert_eq!(expected[1], ciphertext[1]);

        let decrypted = cipher.decrypt(ciphertext);
        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn block_roundtrip() {
        let key = [0x020100, 0x0a0908, 0x121110, 0x1a1918];
        let plaintext_bytes = [0x63, 0x69, 0x72, 0x6e, 0x64, 0x20];

        let cipher = Simon48::new(key);
        let ciphertext_bytes = cipher.encrypt_block(plaintext_bytes);
        let decrypted_bytes = cipher.decrypt_block(ciphertext_bytes);

        assert_eq!(plaintext_bytes, decrypted_bytes);
    }

    #[test]
    fn from_bytes_equivalence() {
        let key_bytes = [
            0x00, 0x01, 0x02, 0x08, 0x09, 0x0a, 0x10, 0x11, 0x12, 0x18, 0x19, 0x1a,
        ];
        let key_words = [0x020100, 0x0a0908, 0x121110, 0x1a1918];
        let plaintext = [0x726963, 0x20646e];

        let cipher1 = Simon48::new(key_words);
        let cipher2 = Simon48::from_bytes(key_bytes);

        assert_eq!(cipher1.encrypt(plaintext), cipher2.encrypt(plaintext));
    }
}
