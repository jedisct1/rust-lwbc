use lwbc::{
    Simeck32, Simeck32Whitened, Simeck64, Simeck64Whitened, Simon32, Simon32Whitened, Simon48,
    Simon48Whitened, Simon64, Simon64Whitened, Simon96, Simon96Whitened, Speck32, Speck32Whitened,
    Speck48, Speck48Whitened, Speck64, Speck64Whitened, Speck96, Speck96Whitened,
};
use std::hint::black_box;
use std::time::Instant;

fn main() {
    demo_ciphers();
    println!();
    run_benchmarks();
}

fn demo_ciphers() {
    // SPECK32
    let speck32_key = [0x0100u16, 0x0908, 0x1110, 0x1918];
    let speck32 = Speck32::new(speck32_key);
    let plaintext32 = [0x6574u16, 0x694c];
    let ciphertext32 = speck32.encrypt(plaintext32);
    println!(
        "SPECK32:   plaintext={:04x}{:04x} -> ciphertext={:04x}{:04x}",
        plaintext32[1], plaintext32[0], ciphertext32[1], ciphertext32[0]
    );

    // SPECK48
    let speck48_key = [0x020100u32, 0x0a0908, 0x121110, 0x1a1918];
    let speck48 = Speck48::new(speck48_key);
    let plaintext48 = [0x6d2073u32, 0x696874];
    let ciphertext48 = speck48.encrypt(plaintext48);
    println!(
        "SPECK48:   plaintext={:06x}{:06x} -> ciphertext={:06x}{:06x}",
        plaintext48[1], plaintext48[0], ciphertext48[1], ciphertext48[0]
    );

    // SPECK64
    let speck64_key = [0x03020100u32, 0x0b0a0908, 0x13121110, 0x1b1a1918];
    let speck64 = Speck64::new(speck64_key);
    let plaintext64 = [0x3b726574u32, 0x7475432d];
    let ciphertext64 = speck64.encrypt(plaintext64);
    println!(
        "SPECK64:   plaintext={:08x}{:08x} -> ciphertext={:08x}{:08x}",
        plaintext64[1], plaintext64[0], ciphertext64[1], ciphertext64[0]
    );

    // SPECK96
    let speck96_key = [0x050403020100u64, 0x0d0c0b0a0908, 0x151413121110];
    let speck96 = Speck96::new(speck96_key);
    let plaintext96 = [0x656d6974206eu64, 0x69202c726576];
    let ciphertext96 = speck96.encrypt(plaintext96);
    println!(
        "SPECK96:   plaintext={:012x}{:012x} -> ciphertext={:012x}{:012x}",
        plaintext96[1], plaintext96[0], ciphertext96[1], ciphertext96[0]
    );

    // SIMON32
    let simon32_key = [0x0100u16, 0x0908, 0x1110, 0x1918];
    let simon32 = Simon32::new(simon32_key);
    let simon32_ct = simon32.encrypt(plaintext32);
    println!(
        "SIMON32:   plaintext={:04x}{:04x} -> ciphertext={:04x}{:04x}",
        plaintext32[1], plaintext32[0], simon32_ct[1], simon32_ct[0]
    );

    // SIMON48
    let simon48_key = [0x020100u32, 0x0a0908, 0x121110, 0x1a1918];
    let simon48 = Simon48::new(simon48_key);
    let simon48_pt = [0x726963u32, 0x20646e];
    let simon48_ct = simon48.encrypt(simon48_pt);
    println!(
        "SIMON48:   plaintext={:06x}{:06x} -> ciphertext={:06x}{:06x}",
        simon48_pt[1], simon48_pt[0], simon48_ct[1], simon48_ct[0]
    );

    // SIMON64
    let simon64_key = [0x03020100u32, 0x0b0a0908, 0x13121110, 0x1b1a1918];
    let simon64 = Simon64::new(simon64_key);
    let simon64_pt = [0x656b696cu32, 0x20646e75];
    let simon64_ct = simon64.encrypt(simon64_pt);
    println!(
        "SIMON64:   plaintext={:08x}{:08x} -> ciphertext={:08x}{:08x}",
        simon64_pt[1], simon64_pt[0], simon64_ct[1], simon64_ct[0]
    );

    // SIMON96
    let simon96_key = [0x050403020100u64, 0x0d0c0b0a0908, 0x151413121110];
    let simon96 = Simon96::new(simon96_key);
    let simon96_pt = [0x746168742074u64, 0x73756420666f];
    let simon96_ct = simon96.encrypt(simon96_pt);
    println!(
        "SIMON96:   plaintext={:012x}{:012x} -> ciphertext={:012x}{:012x}",
        simon96_pt[1], simon96_pt[0], simon96_ct[1], simon96_ct[0]
    );

    // SIMECK32
    let simeck32 = Simeck32::new(speck32_key);
    let simeck32_ct = simeck32.encrypt(plaintext32);
    println!(
        "SIMECK32:  plaintext={:04x}{:04x} -> ciphertext={:04x}{:04x}",
        plaintext32[1], plaintext32[0], simeck32_ct[1], simeck32_ct[0]
    );

    // SIMECK64
    let simeck64 = Simeck64::new(speck64_key);
    let simeck64_ct = simeck64.encrypt(plaintext64);
    println!(
        "SIMECK64:  plaintext={:08x}{:08x} -> ciphertext={:08x}{:08x}",
        plaintext64[1], plaintext64[0], simeck64_ct[1], simeck64_ct[0]
    );
}

fn run_benchmarks() {
    println!("Performance Benchmarks");
    println!("----------------------\n");

    const ITERATIONS: u64 = 10_000_000;

    benchmark("SPECK32", 32, || {
        let cipher = Speck32::new([0x0100, 0x0908, 0x1110, 0x1918]);
        let mut data = [0x6574u16, 0x694c];
        for _ in 0..ITERATIONS {
            data = cipher.encrypt(data);
        }
        black_box(data)
    });

    benchmark("SPECK48", 48, || {
        let cipher = Speck48::new([0x020100, 0x0a0908, 0x121110, 0x1a1918]);
        let mut data = [0x6d2073u32, 0x696874];
        for _ in 0..ITERATIONS {
            data = cipher.encrypt(data);
        }
        black_box(data)
    });

    benchmark("SPECK64", 64, || {
        let cipher = Speck64::new([0x03020100, 0x0b0a0908, 0x13121110, 0x1b1a1918]);
        let mut data = [0x3b726574u32, 0x7475432d];
        for _ in 0..ITERATIONS {
            data = cipher.encrypt(data);
        }
        black_box(data)
    });

    benchmark("SPECK96", 96, || {
        let cipher = Speck96::new([0x050403020100, 0x0d0c0b0a0908, 0x151413121110]);
        let mut data = [0x656d6974206eu64, 0x69202c726576];
        for _ in 0..ITERATIONS {
            data = cipher.encrypt(data);
        }
        black_box(data)
    });

    benchmark("SIMON32", 32, || {
        let cipher = Simon32::new([0x0100, 0x0908, 0x1110, 0x1918]);
        let mut data = [0x6574u16, 0x694c];
        for _ in 0..ITERATIONS {
            data = cipher.encrypt(data);
        }
        black_box(data)
    });

    benchmark("SIMON48", 48, || {
        let cipher = Simon48::new([0x020100, 0x0a0908, 0x121110, 0x1a1918]);
        let mut data = [0x726963u32, 0x20646e];
        for _ in 0..ITERATIONS {
            data = cipher.encrypt(data);
        }
        black_box(data)
    });

    benchmark("SIMON64", 64, || {
        let cipher = Simon64::new([0x03020100, 0x0b0a0908, 0x13121110, 0x1b1a1918]);
        let mut data = [0x656b696cu32, 0x20646e75];
        for _ in 0..ITERATIONS {
            data = cipher.encrypt(data);
        }
        black_box(data)
    });

    benchmark("SIMON96", 96, || {
        let cipher = Simon96::new([0x050403020100, 0x0d0c0b0a0908, 0x151413121110]);
        let mut data = [0x746168742074u64, 0x73756420666f];
        for _ in 0..ITERATIONS {
            data = cipher.encrypt(data);
        }
        black_box(data)
    });

    benchmark("SIMECK32", 32, || {
        let cipher = Simeck32::new([0x0100, 0x0908, 0x1110, 0x1918]);
        let mut data = [0x6574u16, 0x694c];
        for _ in 0..ITERATIONS {
            data = cipher.encrypt(data);
        }
        black_box(data)
    });

    benchmark("SIMECK64", 64, || {
        let cipher = Simeck64::new([0x03020100, 0x0b0a0908, 0x13121110, 0x1b1a1918]);
        let mut data = [0x656b696cu32, 0x20646e75];
        for _ in 0..ITERATIONS {
            data = cipher.encrypt(data);
        }
        black_box(data)
    });

    println!();

    benchmark("SPECK32W", 32, || {
        let cipher = Speck32Whitened::new([
            0x0100, 0x0908, 0x1110, 0x1918, 0xdead, 0xbeef, 0xcafe, 0xbabe,
        ]);
        let mut data = [0x6574u16, 0x694c];
        for _ in 0..ITERATIONS {
            data = cipher.encrypt(data);
        }
        black_box(data)
    });

    benchmark("SPECK48W", 48, || {
        let cipher = Speck48Whitened::new([
            0x020100, 0x0a0908, 0x121110, 0x1a1918, 0xdeadbe, 0xcafeba, 0x123456, 0x9abcde,
        ]);
        let mut data = [0x6d2073u32, 0x696874];
        for _ in 0..ITERATIONS {
            data = cipher.encrypt(data);
        }
        black_box(data)
    });

    benchmark("SPECK64W", 64, || {
        let cipher = Speck64Whitened::new([
            0x03020100, 0x0b0a0908, 0x13121110, 0x1b1a1918, 0xdeadbeef, 0xcafebabe, 0x12345678,
            0x9abcdef0,
        ]);
        let mut data = [0x3b726574u32, 0x7475432d];
        for _ in 0..ITERATIONS {
            data = cipher.encrypt(data);
        }
        black_box(data)
    });

    benchmark("SPECK96W", 96, || {
        let cipher = Speck96Whitened::new([
            0x050403020100,
            0x0d0c0b0a0908,
            0x151413121110,
            0xdeadbeefcafe,
            0xbabe12345678,
            0x9abcdef01234,
            0x567890abcdef,
        ]);
        let mut data = [0x656d6974206eu64, 0x69202c726576];
        for _ in 0..ITERATIONS {
            data = cipher.encrypt(data);
        }
        black_box(data)
    });

    benchmark("SIMON32W", 32, || {
        let cipher = Simon32Whitened::new([
            0x0100, 0x0908, 0x1110, 0x1918, 0x1234, 0x5678, 0xabcd, 0xef01,
        ]);
        let mut data = [0x6574u16, 0x694c];
        for _ in 0..ITERATIONS {
            data = cipher.encrypt(data);
        }
        black_box(data)
    });

    benchmark("SIMON48W", 48, || {
        let cipher = Simon48Whitened::new([
            0x020100, 0x0a0908, 0x121110, 0x1a1918, 0xdeadbe, 0xcafeba, 0x123456, 0x9abcde,
        ]);
        let mut data = [0x726963u32, 0x20646e];
        for _ in 0..ITERATIONS {
            data = cipher.encrypt(data);
        }
        black_box(data)
    });

    benchmark("SIMON64W", 64, || {
        let cipher = Simon64Whitened::new([
            0x03020100, 0x0b0a0908, 0x13121110, 0x1b1a1918, 0xaaaabbbb, 0xccccdddd, 0xeeee1111,
            0x22223333,
        ]);
        let mut data = [0x656b696cu32, 0x20646e75];
        for _ in 0..ITERATIONS {
            data = cipher.encrypt(data);
        }
        black_box(data)
    });

    benchmark("SIMON96W", 96, || {
        let cipher = Simon96Whitened::new([
            0x050403020100,
            0x0d0c0b0a0908,
            0x151413121110,
            0xaabbccddeeff,
            0x112233445566,
            0x778899aabbcc,
            0xddeeff001122,
        ]);
        let mut data = [0x746168742074u64, 0x73756420666f];
        for _ in 0..ITERATIONS {
            data = cipher.encrypt(data);
        }
        black_box(data)
    });

    benchmark("SIMECK32W", 32, || {
        let cipher = Simeck32Whitened::new([
            0x0100, 0x0908, 0x1110, 0x1918, 0xfeed, 0xface, 0xdead, 0xc0de,
        ]);
        let mut data = [0x6574u16, 0x694c];
        for _ in 0..ITERATIONS {
            data = cipher.encrypt(data);
        }
        black_box(data)
    });

    benchmark("SIMECK64W", 64, || {
        let cipher = Simeck64Whitened::new([
            0x03020100, 0x0b0a0908, 0x13121110, 0x1b1a1918, 0x11111111, 0x22222222, 0x33333333,
            0x44444444,
        ]);
        let mut data = [0x656b696cu32, 0x20646e75];
        for _ in 0..ITERATIONS {
            data = cipher.encrypt(data);
        }
        black_box(data)
    });
}

fn benchmark<F, T>(name: &str, block_bits: u32, f: F)
where
    F: FnOnce() -> T,
{
    const ITERATIONS: u64 = 10_000_000;
    let start = Instant::now();
    let _ = f();
    let elapsed = start.elapsed();
    let ops_per_sec = ITERATIONS as f64 / elapsed.as_secs_f64();
    let throughput_gbps = (ops_per_sec * block_bits as f64) / 1_000_000_000.0;
    println!(
        "{:10} {:>6.0} ms  {:>6.1}M ops/s  {:.2} Gbps",
        name,
        elapsed.as_millis(),
        ops_per_sec / 1_000_000.0,
        throughput_gbps
    );
}
