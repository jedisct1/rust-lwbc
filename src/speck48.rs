const MASK: u32 = 0xFFFFFF;

#[inline(always)]
fn rotl24(x: u32, n: u32) -> u32 {
    ((x << n) | (x >> (24 - n))) & MASK
}

#[inline(always)]
fn rotr24(x: u32, n: u32) -> u32 {
    ((x >> n) | (x << (24 - n))) & MASK
}

#[inline(always)]
fn add24(a: u32, b: u32) -> u32 {
    (a.wrapping_add(b)) & MASK
}

#[inline(always)]
fn sub24(a: u32, b: u32) -> u32 {
    (a.wrapping_sub(b)) & MASK
}

pub struct Speck48 {
    round_keys: [u32; 23],
}

impl Speck48 {
    const ROUNDS: usize = 23;
    const ALPHA: u32 = 8;
    const BETA: u32 = 3;

    pub fn new(key: [u32; 4]) -> Self {
        let mut cipher = Self {
            round_keys: [0; 23],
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
        let mut k = key[0];
        let mut l = [key[1], key[2], key[3]];

        self.round_keys[0] = k;

        let mut i = 0;
        while i + 3 <= Self::ROUNDS - 1 {
            l[0] = add24(k, rotr24(l[0], Self::ALPHA)) ^ i as u32;
            k = rotl24(k, Self::BETA) ^ l[0];
            self.round_keys[i + 1] = k;

            l[1] = add24(k, rotr24(l[1], Self::ALPHA)) ^ (i + 1) as u32;
            k = rotl24(k, Self::BETA) ^ l[1];
            self.round_keys[i + 2] = k;

            l[2] = add24(k, rotr24(l[2], Self::ALPHA)) ^ (i + 2) as u32;
            k = rotl24(k, Self::BETA) ^ l[2];
            self.round_keys[i + 3] = k;

            i += 3;
        }
        while i < Self::ROUNDS - 1 {
            l[i % 3] = add24(k, rotr24(l[i % 3], Self::ALPHA)) ^ i as u32;
            k = rotl24(k, Self::BETA) ^ l[i % 3];
            self.round_keys[i + 1] = k;
            i += 1;
        }
    }

    #[inline(always)]
    pub fn encrypt(&self, plaintext: [u32; 2]) -> [u32; 2] {
        let mut x = plaintext[0];
        let mut y = plaintext[1];

        for k in &self.round_keys {
            x = add24(rotr24(x, Self::ALPHA), y) ^ k;
            y = rotl24(y, Self::BETA) ^ x;
        }

        [x, y]
    }

    #[inline(always)]
    pub fn decrypt(&self, ciphertext: [u32; 2]) -> [u32; 2] {
        let mut x = ciphertext[0];
        let mut y = ciphertext[1];

        for k in self.round_keys.iter().rev() {
            y = rotr24(y ^ x, Self::BETA);
            x = rotl24(sub24(x ^ k, y), Self::ALPHA);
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
        let plaintext = [0x6d2073, 0x696874];

        let cipher = Speck48::new(key);
        let ciphertext = cipher.encrypt(plaintext);
        let decrypted = cipher.decrypt(ciphertext);

        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn official_test_vector() {
        let key = [0x020100, 0x0a0908, 0x121110, 0x1a1918];
        let plaintext = [0x6d2073, 0x696874];
        let expected = [0x735e10, 0xb6445d];

        let cipher = Speck48::new(key);
        let ciphertext = cipher.encrypt(plaintext);

        assert_eq!(expected[0], ciphertext[0]);
        assert_eq!(expected[1], ciphertext[1]);

        let decrypted = cipher.decrypt(ciphertext);
        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn block_roundtrip() {
        let key = [0x020100, 0x0a0908, 0x121110, 0x1a1918];
        let plaintext_bytes = [0x73, 0x20, 0x6d, 0x74, 0x68, 0x69];

        let cipher = Speck48::new(key);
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
        let plaintext = [0x6d2073, 0x696874];

        let cipher1 = Speck48::new(key_words);
        let cipher2 = Speck48::from_bytes(key_bytes);

        assert_eq!(cipher1.encrypt(plaintext), cipher2.encrypt(plaintext));
    }
}
