use crate::simeck32::Simeck32;
use crate::simeck64::Simeck64;
use crate::simon32::Simon32;
use crate::simon48::Simon48;
use crate::simon64::Simon64;
use crate::simon96::Simon96;
use crate::speck32::Speck32;
use crate::speck48::Speck48;
use crate::speck64::Speck64;
use crate::speck96::Speck96;

pub trait BlockCipher<Word: Copy> {
    fn new(key: [Word; 4]) -> Self;
    fn encrypt(&self, plaintext: [Word; 2]) -> [Word; 2];
    fn decrypt(&self, ciphertext: [Word; 2]) -> [Word; 2];
}

macro_rules! impl_block_cipher {
    ($cipher:ty, $word:ty) => {
        impl BlockCipher<$word> for $cipher {
            fn new(key: [$word; 4]) -> Self {
                <$cipher>::new(key)
            }
            fn encrypt(&self, plaintext: [$word; 2]) -> [$word; 2] {
                self.encrypt(plaintext)
            }
            fn decrypt(&self, ciphertext: [$word; 2]) -> [$word; 2] {
                self.decrypt(ciphertext)
            }
        }
    };
}

impl_block_cipher!(Speck32, u16);
impl_block_cipher!(Speck64, u32);
impl_block_cipher!(Simon32, u16);
impl_block_cipher!(Simon64, u32);
impl_block_cipher!(Simeck32, u16);
impl_block_cipher!(Simeck64, u32);

pub struct Whitened<C, Word>
where
    Word: Copy + core::ops::BitXor<Output = Word>,
{
    cipher: C,
    pre_key: [Word; 2],
    post_key: [Word; 2],
}

impl<C, Word> Whitened<C, Word>
where
    C: BlockCipher<Word>,
    Word: Copy + core::ops::BitXor<Output = Word>,
{
    pub fn new(key: [Word; 8]) -> Self {
        Self {
            cipher: C::new([key[0], key[1], key[2], key[3]]),
            pre_key: [key[4], key[5]],
            post_key: [key[6], key[7]],
        }
    }

    #[inline(always)]
    pub fn encrypt(&self, plaintext: [Word; 2]) -> [Word; 2] {
        let whitened = [
            plaintext[0] ^ self.pre_key[0],
            plaintext[1] ^ self.pre_key[1],
        ];
        let encrypted = self.cipher.encrypt(whitened);
        [
            encrypted[0] ^ self.post_key[0],
            encrypted[1] ^ self.post_key[1],
        ]
    }

    #[inline(always)]
    pub fn decrypt(&self, ciphertext: [Word; 2]) -> [Word; 2] {
        let unwhitened = [
            ciphertext[0] ^ self.post_key[0],
            ciphertext[1] ^ self.post_key[1],
        ];
        let decrypted = self.cipher.decrypt(unwhitened);
        [
            decrypted[0] ^ self.pre_key[0],
            decrypted[1] ^ self.pre_key[1],
        ]
    }
}

impl<C> Whitened<C, u16>
where
    C: BlockCipher<u16>,
{
    pub fn from_bytes(key: [u8; 16]) -> Self {
        Self::new([
            u16::from_le_bytes(key[0..2].try_into().unwrap()),
            u16::from_le_bytes(key[2..4].try_into().unwrap()),
            u16::from_le_bytes(key[4..6].try_into().unwrap()),
            u16::from_le_bytes(key[6..8].try_into().unwrap()),
            u16::from_le_bytes(key[8..10].try_into().unwrap()),
            u16::from_le_bytes(key[10..12].try_into().unwrap()),
            u16::from_le_bytes(key[12..14].try_into().unwrap()),
            u16::from_le_bytes(key[14..16].try_into().unwrap()),
        ])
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

impl<C> Whitened<C, u32>
where
    C: BlockCipher<u32>,
{
    pub fn from_bytes(key: [u8; 32]) -> Self {
        Self::new([
            u32::from_le_bytes(key[0..4].try_into().unwrap()),
            u32::from_le_bytes(key[4..8].try_into().unwrap()),
            u32::from_le_bytes(key[8..12].try_into().unwrap()),
            u32::from_le_bytes(key[12..16].try_into().unwrap()),
            u32::from_le_bytes(key[16..20].try_into().unwrap()),
            u32::from_le_bytes(key[20..24].try_into().unwrap()),
            u32::from_le_bytes(key[24..28].try_into().unwrap()),
            u32::from_le_bytes(key[28..32].try_into().unwrap()),
        ])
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

pub type Speck32Whitened = Whitened<Speck32, u16>;
pub type Speck64Whitened = Whitened<Speck64, u32>;
pub type Simon32Whitened = Whitened<Simon32, u16>;
pub type Simon64Whitened = Whitened<Simon64, u32>;
pub type Simeck32Whitened = Whitened<Simeck32, u16>;
pub type Simeck64Whitened = Whitened<Simeck64, u32>;

macro_rules! whitened_48 {
    ($name:ident, $cipher:ty) => {
        pub struct $name {
            cipher: $cipher,
            pre_key: [u32; 2],
            post_key: [u32; 2],
        }

        impl $name {
            pub fn new(key: [u32; 8]) -> Self {
                Self {
                    cipher: <$cipher>::new([key[0], key[1], key[2], key[3]]),
                    pre_key: [key[4], key[5]],
                    post_key: [key[6], key[7]],
                }
            }

            pub fn from_bytes(key: [u8; 24]) -> Self {
                Self::new([
                    read_le24(&key[0..3]),
                    read_le24(&key[3..6]),
                    read_le24(&key[6..9]),
                    read_le24(&key[9..12]),
                    read_le24(&key[12..15]),
                    read_le24(&key[15..18]),
                    read_le24(&key[18..21]),
                    read_le24(&key[21..24]),
                ])
            }

            #[inline(always)]
            pub fn encrypt(&self, plaintext: [u32; 2]) -> [u32; 2] {
                let whitened = [
                    plaintext[0] ^ self.pre_key[0],
                    plaintext[1] ^ self.pre_key[1],
                ];
                let encrypted = self.cipher.encrypt(whitened);
                [
                    encrypted[0] ^ self.post_key[0],
                    encrypted[1] ^ self.post_key[1],
                ]
            }

            #[inline(always)]
            pub fn decrypt(&self, ciphertext: [u32; 2]) -> [u32; 2] {
                let unwhitened = [
                    ciphertext[0] ^ self.post_key[0],
                    ciphertext[1] ^ self.post_key[1],
                ];
                let decrypted = self.cipher.decrypt(unwhitened);
                [
                    decrypted[0] ^ self.pre_key[0],
                    decrypted[1] ^ self.pre_key[1],
                ]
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
    };
}

macro_rules! whitened_96 {
    ($name:ident, $cipher:ty) => {
        pub struct $name {
            cipher: $cipher,
            pre_key: [u64; 2],
            post_key: [u64; 2],
        }

        impl $name {
            pub fn new(key: [u64; 7]) -> Self {
                Self {
                    cipher: <$cipher>::new([key[0], key[1], key[2]]),
                    pre_key: [key[3], key[4]],
                    post_key: [key[5], key[6]],
                }
            }

            pub fn from_bytes(key: [u8; 42]) -> Self {
                Self::new([
                    read_le48(&key[0..6]),
                    read_le48(&key[6..12]),
                    read_le48(&key[12..18]),
                    read_le48(&key[18..24]),
                    read_le48(&key[24..30]),
                    read_le48(&key[30..36]),
                    read_le48(&key[36..42]),
                ])
            }

            #[inline(always)]
            pub fn encrypt(&self, plaintext: [u64; 2]) -> [u64; 2] {
                let whitened = [
                    plaintext[0] ^ self.pre_key[0],
                    plaintext[1] ^ self.pre_key[1],
                ];
                let encrypted = self.cipher.encrypt(whitened);
                [
                    encrypted[0] ^ self.post_key[0],
                    encrypted[1] ^ self.post_key[1],
                ]
            }

            #[inline(always)]
            pub fn decrypt(&self, ciphertext: [u64; 2]) -> [u64; 2] {
                let unwhitened = [
                    ciphertext[0] ^ self.post_key[0],
                    ciphertext[1] ^ self.post_key[1],
                ];
                let decrypted = self.cipher.decrypt(unwhitened);
                [
                    decrypted[0] ^ self.pre_key[0],
                    decrypted[1] ^ self.pre_key[1],
                ]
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
    };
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

whitened_48!(Speck48Whitened, Speck48);
whitened_48!(Simon48Whitened, Simon48);
whitened_96!(Speck96Whitened, Speck96);
whitened_96!(Simon96Whitened, Simon96);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn speck32_whitened_roundtrip() {
        let key = [
            0x0100, 0x0908, 0x1110, 0x1918, 0xdead, 0xbeef, 0xcafe, 0xbabe,
        ];
        let plaintext = [0x6574, 0x694c];

        let cipher = Speck32Whitened::new(key);
        let ciphertext = cipher.encrypt(plaintext);
        let decrypted = cipher.decrypt(ciphertext);

        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn speck64_whitened_roundtrip() {
        let key = [
            0x03020100, 0x0b0a0908, 0x13121110, 0x1b1a1918, 0xdeadbeef, 0xcafebabe, 0x12345678,
            0x9abcdef0,
        ];
        let plaintext = [0x3b726574, 0x7475432d];

        let cipher = Speck64Whitened::new(key);
        let ciphertext = cipher.encrypt(plaintext);
        let decrypted = cipher.decrypt(ciphertext);

        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn simon32_whitened_roundtrip() {
        let key = [
            0x0100, 0x0908, 0x1110, 0x1918, 0x1234, 0x5678, 0xabcd, 0xef01,
        ];
        let plaintext = [0x6565, 0x6877];

        let cipher = Simon32Whitened::new(key);
        let ciphertext = cipher.encrypt(plaintext);
        let decrypted = cipher.decrypt(ciphertext);

        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn simon64_whitened_roundtrip() {
        let key = [
            0x03020100, 0x0b0a0908, 0x13121110, 0x1b1a1918, 0xaaaabbbb, 0xccccdddd, 0xeeee1111,
            0x22223333,
        ];
        let plaintext = [0x656b696c, 0x20646e75];

        let cipher = Simon64Whitened::new(key);
        let ciphertext = cipher.encrypt(plaintext);
        let decrypted = cipher.decrypt(ciphertext);

        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn simeck32_whitened_roundtrip() {
        let key = [
            0x0100, 0x0908, 0x1110, 0x1918, 0xfeed, 0xface, 0xdead, 0xc0de,
        ];
        let plaintext = [0x6877, 0x6565];

        let cipher = Simeck32Whitened::new(key);
        let ciphertext = cipher.encrypt(plaintext);
        let decrypted = cipher.decrypt(ciphertext);

        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn simeck64_whitened_roundtrip() {
        let key = [
            0x03020100, 0x0b0a0908, 0x13121110, 0x1b1a1918, 0x11111111, 0x22222222, 0x33333333,
            0x44444444,
        ];
        let plaintext = [0x656b696c, 0x20646e75];

        let cipher = Simeck64Whitened::new(key);
        let ciphertext = cipher.encrypt(plaintext);
        let decrypted = cipher.decrypt(ciphertext);

        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn speck32_whitened_block_roundtrip() {
        let key = [
            0x0100, 0x0908, 0x1110, 0x1918, 0xdead, 0xbeef, 0xcafe, 0xbabe,
        ];
        let plaintext_bytes = [0x74, 0x65, 0x4c, 0x69];

        let cipher = Speck32Whitened::new(key);
        let ciphertext_bytes = cipher.encrypt_block(plaintext_bytes);
        let decrypted_bytes = cipher.decrypt_block(ciphertext_bytes);

        assert_eq!(plaintext_bytes, decrypted_bytes);
    }

    #[test]
    fn speck64_whitened_block_roundtrip() {
        let key = [
            0x03020100, 0x0b0a0908, 0x13121110, 0x1b1a1918, 0xdeadbeef, 0xcafebabe, 0x12345678,
            0x9abcdef0,
        ];
        let plaintext_bytes = [0x74, 0x65, 0x72, 0x3b, 0x2d, 0x43, 0x75, 0x74];

        let cipher = Speck64Whitened::new(key);
        let ciphertext_bytes = cipher.encrypt_block(plaintext_bytes);
        let decrypted_bytes = cipher.decrypt_block(ciphertext_bytes);

        assert_eq!(plaintext_bytes, decrypted_bytes);
    }

    #[test]
    fn speck48_whitened_roundtrip() {
        let key = [
            0x020100, 0x0a0908, 0x121110, 0x1a1918, 0xdeadbe, 0xcafeba, 0x123456, 0x9abcde,
        ];
        let plaintext = [0x6d2073, 0x696874];

        let cipher = Speck48Whitened::new(key);
        let ciphertext = cipher.encrypt(plaintext);
        let decrypted = cipher.decrypt(ciphertext);

        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn simon48_whitened_roundtrip() {
        let key = [
            0x020100, 0x0a0908, 0x121110, 0x1a1918, 0xdeadbe, 0xcafeba, 0x123456, 0x9abcde,
        ];
        let plaintext = [0x726963, 0x20646e];

        let cipher = Simon48Whitened::new(key);
        let ciphertext = cipher.encrypt(plaintext);
        let decrypted = cipher.decrypt(ciphertext);

        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn speck96_whitened_roundtrip() {
        let key = [
            0x050403020100,
            0x0d0c0b0a0908,
            0x151413121110,
            0xdeadbeefcafe,
            0xbabe12345678,
            0x9abcdef01234,
            0x567890abcdef,
        ];
        let plaintext = [0x656d6974206e, 0x69202c726576];

        let cipher = Speck96Whitened::new(key);
        let ciphertext = cipher.encrypt(plaintext);
        let decrypted = cipher.decrypt(ciphertext);

        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn simon96_whitened_roundtrip() {
        let key = [
            0x050403020100,
            0x0d0c0b0a0908,
            0x151413121110,
            0xaabbccddeeff,
            0x112233445566,
            0x778899aabbcc,
            0xddeeff001122,
        ];
        let plaintext = [0x746168742074, 0x73756420666f];

        let cipher = Simon96Whitened::new(key);
        let ciphertext = cipher.encrypt(plaintext);
        let decrypted = cipher.decrypt(ciphertext);

        assert_eq!(plaintext, decrypted);
    }

    #[test]
    fn speck48_whitened_block_roundtrip() {
        let key = [
            0x020100, 0x0a0908, 0x121110, 0x1a1918, 0xdeadbe, 0xcafeba, 0x123456, 0x9abcde,
        ];
        let plaintext_bytes = [0x73, 0x20, 0x6d, 0x74, 0x68, 0x69];

        let cipher = Speck48Whitened::new(key);
        let ciphertext_bytes = cipher.encrypt_block(plaintext_bytes);
        let decrypted_bytes = cipher.decrypt_block(ciphertext_bytes);

        assert_eq!(plaintext_bytes, decrypted_bytes);
    }

    #[test]
    fn speck96_whitened_block_roundtrip() {
        let key = [
            0x050403020100,
            0x0d0c0b0a0908,
            0x151413121110,
            0xdeadbeefcafe,
            0xbabe12345678,
            0x9abcdef01234,
            0x567890abcdef,
        ];
        let plaintext_bytes = [0x6e, 0x20, 0x74, 0x69, 0x6d, 0x65, 0x76, 0x65, 0x72, 0x2c, 0x20, 0x69];

        let cipher = Speck96Whitened::new(key);
        let ciphertext_bytes = cipher.encrypt_block(plaintext_bytes);
        let decrypted_bytes = cipher.decrypt_block(ciphertext_bytes);

        assert_eq!(plaintext_bytes, decrypted_bytes);
    }

    #[test]
    fn simon96_whitened_block_roundtrip() {
        let key = [
            0x050403020100,
            0x0d0c0b0a0908,
            0x151413121110,
            0xaabbccddeeff,
            0x112233445566,
            0x778899aabbcc,
            0xddeeff001122,
        ];
        let plaintext_bytes = [0x74, 0x20, 0x74, 0x68, 0x61, 0x74, 0x6f, 0x66, 0x20, 0x64, 0x75, 0x73];

        let cipher = Simon96Whitened::new(key);
        let ciphertext_bytes = cipher.encrypt_block(plaintext_bytes);
        let decrypted_bytes = cipher.decrypt_block(ciphertext_bytes);

        assert_eq!(plaintext_bytes, decrypted_bytes);
    }

    #[test]
    fn whitening_changes_ciphertext() {
        let base_key = [0x0100, 0x0908, 0x1110, 0x1918];
        let whitening_key = [
            0x0100, 0x0908, 0x1110, 0x1918, 0xdead, 0xbeef, 0xcafe, 0xbabe,
        ];
        let plaintext = [0x6574, 0x694c];

        let base_cipher = Speck32::new(base_key);
        let whitened_cipher = Speck32Whitened::new(whitening_key);

        let base_ciphertext = base_cipher.encrypt(plaintext);
        let whitened_ciphertext = whitened_cipher.encrypt(plaintext);

        assert!(
            base_ciphertext[0] != whitened_ciphertext[0]
                || base_ciphertext[1] != whitened_ciphertext[1]
        );
    }
}
