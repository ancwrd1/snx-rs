//! MD4 (RFC 1320), which EAP-MSCHAPv2 hashes passwords with. OpenSSL 3 has it in the legacy provider only, which
//! need not be there. It is broken, and not for any other use.

const BLOCK_LEN: usize = 64;

/// The order in which each round takes the words of a block.
const WORDS: [[usize; 16]; 3] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15],
    [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15],
];
const SHIFTS: [[u32; 4]; 3] = [[3, 7, 11, 19], [3, 5, 9, 13], [3, 9, 11, 15]];
const CONSTANTS: [u32; 3] = [0, 0x5a827999, 0x6ed9eba1];

pub(crate) fn md4(data: &[u8]) -> [u8; 16] {
    // padded with a one bit, zeros, and the length in bits, little-endian
    let mut message = data.to_vec();
    message.push(0x80);
    message.resize((message.len() + 8).next_multiple_of(BLOCK_LEN) - 8, 0);
    message.extend((data.len() as u64 * 8).to_le_bytes());

    let mut state = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
    for block in message.as_chunks::<BLOCK_LEN>().0 {
        compress(&mut state, block);
    }

    let mut digest = [0; 16];
    for (out, word) in digest.as_chunks_mut().0.iter_mut().zip(state) {
        *out = word.to_le_bytes();
    }
    digest
}

fn compress(state: &mut [u32; 4], block: &[u8; BLOCK_LEN]) {
    let words = block.as_chunks().0;
    let [mut a, mut b, mut c, mut d] = *state;

    for round in 0..3 {
        for (step, word) in WORDS[round].into_iter().enumerate() {
            let mixed = match round {
                0 => (b & c) | (!b & d),
                1 => (b & c) | (b & d) | (c & d),
                _ => b ^ c ^ d,
            };
            let sum = a
                .wrapping_add(mixed)
                .wrapping_add(u32::from_le_bytes(words[word]))
                .wrapping_add(CONSTANTS[round]);
            (a, b, c, d) = (d, sum.rotate_left(SHIFTS[round][step % 4]), b, c);
        }
    }

    for (word, value) in state.iter_mut().zip([a, b, c, d]) {
        *word = word.wrapping_add(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test suite of RFC 1320, appendix A.5.
    #[test]
    fn test_rfc_vectors() {
        for (data, digest) in [
            ("", "31d6cfe0d16ae931b73c59d7e0c089c0"),
            ("a", "bde52cb31de33e46245e05fbdbd6fb24"),
            ("abc", "a448017aaf21d8525fc10ae87aa6729d"),
            ("message digest", "d9130a8164549fe818874806e1c7014b"),
            ("abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"),
            (
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "043f8582f241db351ce627e153e7f0e4",
            ),
            (
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "e33b4ddc9c38f2199c3e7b164fcc0536",
            ),
        ] {
            assert_eq!(hex::encode(md4(data.as_bytes())), digest, "{data}");
        }
    }
}
