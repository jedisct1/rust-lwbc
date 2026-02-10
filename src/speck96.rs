const MASK: u64 = 0xFFFFFFFFFFFF;

#[inline(always)]
fn rotl48(x: u64, n: u32) -> u64 {
    ((x << n) | (x >> (48 - n))) & MASK
}

#[inline(always)]
fn rotr48(x: u64, n: u32) -> u64 {
    ((x >> n) | (x << (48 - n))) & MASK
}

#[inline(always)]
fn add48(a: u64, b: u64) -> u64 {
    (a.wrapping_add(b)) & MASK
}

#[inline(always)]
fn sub48(a: u64, b: u64) -> u64 {
    (a.wrapping_sub(b)) & MASK
}

pub struct Speck96 {
    round_keys: [u64; 29],
}

impl Speck96 {
    const ROUNDS: usize = 29;
    const ALPHA: u32 = 8;
    const BETA: u32 = 3;

    pub fn new(key: [u64; 3]) -> Self {
        let mut cipher = Self {
            round_keys: [0; 29],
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
        let mut k = key[0];
        let mut l = [key[1], key[2]];

        self.round_keys[0] = k;

        let mut i = 0u64;
        while (i as usize) + 2 <= Self::ROUNDS - 1 {
            l[0] = add48(k, rotr48(l[0], Self::ALPHA)) ^ i;
            k = rotl48(k, Self::BETA) ^ l[0];
            self.round_keys[i as usize + 1] = k;

            l[1] = add48(k, rotr48(l[1], Self::ALPHA)) ^ (i + 1);
            k = rotl48(k, Self::BETA) ^ l[1];
            self.round_keys[i as usize + 2] = k;

            i += 2;
        }
        while (i as usize) < Self::ROUNDS - 1 {
            let idx = (i as usize) % 2;
            l[idx] = add48(k, rotr48(l[idx], Self::ALPHA)) ^ i;
            k = rotl48(k, Self::BETA) ^ l[idx];
            self.round_keys[i as usize + 1] = k;
            i += 1;
        }
    }

    #[inline(always)]
    pub fn encrypt(&self, plaintext: [u64; 2]) -> [u64; 2] {
        let mut x = plaintext[0];
        let mut y = plaintext[1];

        for k in &self.round_keys {
            x = add48(rotr48(x, Self::ALPHA), y) ^ k;
            y = rotl48(y, Self::BETA) ^ x;
        }

        [x, y]
    }

    #[inline(always)]
    pub fn decrypt(&self, ciphertext: [u64; 2]) -> [u64; 2] {
        let mut x = ciphertext[0];
        let mut y = ciphertext[1];

        for k in self.round_keys.iter().rev() {
            y = rotr48(y ^ x, Self::BETA);
            x = rotl48(sub48(x ^ k, y), Self::ALPHA);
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
        let plaintext = [0x656d6974206e, 0x69202c726576];

        let cipher = Speck96::new(key);
        let ciphertext = cipher.encrypt(plaintext);
        let decrypted = cipher.decrypt(ciphertext);

        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn official_test_vector() {
        let key = [0x050403020100, 0x0d0c0b0a0908, 0x151413121110];
        let plaintext = [0x656d6974206e, 0x69202c726576];
        let expected = [0x2bf31072228a, 0x7ae440252ee6];

        let cipher = Speck96::new(key);
        let ciphertext = cipher.encrypt(plaintext);

        assert_eq!(expected[0], ciphertext[0]);
        assert_eq!(expected[1], ciphertext[1]);

        let decrypted = cipher.decrypt(ciphertext);
        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn block_roundtrip() {
        let key = [0x050403020100, 0x0d0c0b0a0908, 0x151413121110];
        let plaintext_bytes = [0x6e, 0x20, 0x74, 0x69, 0x6d, 0x65, 0x76, 0x65, 0x72, 0x2c, 0x20, 0x69];

        let cipher = Speck96::new(key);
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
        let plaintext = [0x656d6974206e, 0x69202c726576];

        let cipher1 = Speck96::new(key_words);
        let cipher2 = Speck96::from_bytes(key_bytes);

        assert_eq!(cipher1.encrypt(plaintext), cipher2.encrypt(plaintext));
    }
}
