use std::collections::HashMap;
use std::io;

use rand::RngExt;
use sha2::{Digest, Sha256};

use super::go_rng::GoRng;

#[derive(Clone)]
pub(super) struct Table {
    encode: Vec<Vec<[u8; 4]>>,
    decode: HashMap<u32, u8>,
    hints: [bool; 256],
    padding: Vec<u8>,
}

impl Table {
    pub(super) fn new(key: &str, mode: &str, custom: &str) -> io::Result<Self> {
        let ascii = matches!(mode, "ascii" | "prefer_ascii");
        if !matches!(
            mode,
            "" | "ascii" | "entropy" | "prefer_ascii" | "prefer_entropy"
        ) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid sudoku table type",
            ));
        }
        if !custom.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "sudoku custom tables are not supported yet",
            ));
        }
        let grids = grids();
        let mut seed = [0u8; 8];
        seed.copy_from_slice(&Sha256::digest(key.as_bytes())[..8]);
        let mut rng = GoRng::new(i64::from_be_bytes(seed));
        let mut shuffled = grids.clone();
        for i in (1..shuffled.len()).rev() {
            shuffled.swap(i, rng.int31n(i + 1));
        }

        let mut encode = vec![Vec::new(); 256];
        let mut decode = HashMap::new();
        let positions = combinations();
        for byte in 0..256u16 {
            let target = shuffled[byte as usize];
            for positions in &positions {
                let mut unique = None;
                let mut count = 0;
                for candidate in &grids {
                    if positions.iter().all(|&pos| candidate[pos] == target[pos]) {
                        count += 1;
                        unique = Some(candidate);
                        if count > 1 {
                            break;
                        }
                    }
                }
                if count == 1 {
                    let mut hint = [0u8; 4];
                    for (index, &pos) in positions.iter().enumerate() {
                        hint[index] = if ascii {
                            let value = 0x40 | ((target[pos] - 1) << 4) | pos as u8;
                            if value == 0x7f { b'\n' } else { value }
                        } else {
                            ((target[pos] - 1) << 5) | pos as u8
                        };
                    }
                    // Go's implementation uses the first unique combination for
                    // encoding while retaining every combination for decoding.
                    if encode[byte as usize].is_empty() {
                        encode[byte as usize].push(hint);
                    }
                    decode.insert(pack(hint), byte as u8);
                    let _ = unique;
                }
            }
            if encode[byte as usize].is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "sudoku table has no encoding",
                ));
            }
        }
        let mut hints = [false; 256];
        if ascii {
            for (value, item) in hints.iter_mut().enumerate() {
                *item = value == usize::from(b'\n') || (value as u8 & 0x40) != 0;
            }
        } else {
            for (value, item) in hints.iter_mut().enumerate() {
                *item = (value as u8 & 0x90) == 0;
            }
        }
        let padding = if ascii {
            (0..32).map(|value| 0x20 + value).collect()
        } else {
            (0..8)
                .flat_map(|value| [0x80 + value, 0x10 + value])
                .collect()
        };
        Ok(Self {
            encode,
            decode,
            hints,
            padding,
        })
    }

    pub(super) fn encode(&self, input: &[u8], min: u8, max: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(input.len() * 6);
        let mut rng = rand::rng();
        let threshold = u32::from(min) * (u32::MAX / 100);
        let span = max.saturating_sub(min);
        for &byte in input {
            if rng.random::<u32>()
                <= threshold + rng.random_range(0..=u32::from(span)) * (u32::MAX / 100)
            {
                out.push(self.padding[rng.random_range(0..self.padding.len())]);
            }
            let options = &self.encode[usize::from(byte)];
            let hint = options[rng.random_range(0..options.len())];
            for value in hint {
                if rng.random::<u32>() <= threshold {
                    out.push(self.padding[rng.random_range(0..self.padding.len())]);
                }
                out.push(value);
            }
        }
        out
    }

    pub(super) fn decode(
        &self,
        input: &[u8],
        pending: &mut Vec<u8>,
        hints: &mut [u8; 4],
        count: &mut usize,
    ) -> io::Result<()> {
        for &byte in input {
            if !self.hints[usize::from(byte)] {
                continue;
            }
            hints[*count] = byte;
            *count += 1;
            if *count == 4 {
                let key = pack(*hints);
                let value = self.decode.get(&key).copied().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid sudoku table mapping")
                })?;
                pending.push(value);
                *count = 0;
            }
        }
        Ok(())
    }
}

fn pack(value: [u8; 4]) -> u32 {
    let mut value = value;
    value.sort_unstable();
    u32::from_be_bytes(value)
}

fn combinations() -> Vec<[usize; 4]> {
    let mut out = Vec::new();
    for a in 0..13 {
        for b in a + 1..14 {
            for c in b + 1..15 {
                for d in c + 1..16 {
                    out.push([a, b, c, d]);
                }
            }
        }
    }
    out
}

fn grids() -> Vec<[u8; 16]> {
    let mut out = Vec::new();
    let mut grid = [0u8; 16];
    fn fill(index: usize, grid: &mut [u8; 16], out: &mut Vec<[u8; 16]>) {
        if index == 16 {
            out.push(*grid);
            return;
        }
        let row = index / 4;
        let col = index % 4;
        let box_row = row / 2 * 2;
        let box_col = col / 2 * 2;
        for value in 1..=4 {
            let row_used = (0..4).any(|offset| grid[row * 4 + offset] == value);
            let col_used = (0..4).any(|offset| grid[offset * 4 + col] == value);
            let box_used =
                (0..2).any(|r| (0..2).any(|c| grid[(box_row + r) * 4 + box_col + c] == value));
            if !row_used && !col_used && !box_used {
                grid[index] = value;
                fill(index + 1, grid, out);
                grid[index] = 0;
            }
        }
    }
    fill(0, &mut grid, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::Table;

    #[test]
    fn table_known_answer() {
        let table = Table::new("sudoku-test-key", "prefer_entropy", "").unwrap();
        let mut hash = Sha256::new();
        for entries in &table.encode {
            for entry in entries {
                hash.update(entry);
            }
        }
        assert_eq!(
            hex::encode(hash.finalize()),
            "3d11f65db4aae2608accf91fe4e24d753b03afb3daf52c4db77bec276bcef330"
        );
        assert_eq!(
            table
                .encode
                .iter()
                .take(4)
                .map(|v| v[0])
                .collect::<Vec<_>>(),
            vec![
                [0, 66, 45, 111],
                [64, 34, 100, 14],
                [96, 34, 68, 14],
                [96, 65, 8, 42],
            ]
        );
    }

    #[test]
    fn rng_known_answer() {
        let digest = Sha256::digest(b"sudoku-test-key");
        let mut seed = [0u8; 8];
        seed.copy_from_slice(&digest[..8]);
        let mut rng = super::super::go_rng::GoRng::new(i64::from_be_bytes(seed));
        assert_eq!(
            [
                rng.int31(),
                rng.int31(),
                rng.int31(),
                rng.int31(),
                rng.int31()
            ],
            [
                24_755_328,
                1_209_889_757,
                99_800_872,
                1_067_507_071,
                1_689_918_004
            ]
        );
        let mut values: Vec<usize> = (0..288).collect();
        for i in (1..values.len()).rev() {
            values.swap(i, rng.int31n(i + 1));
        }
        assert_eq!(
            &values[..10],
            &[142, 229, 93, 250, 234, 131, 60, 285, 184, 198]
        );
    }

    #[test]
    fn entropy_and_ascii_round_trip() {
        for mode in ["prefer_entropy", "prefer_ascii"] {
            let table = Table::new("sudoku-round-trip", mode, "").unwrap();
            let input: Vec<u8> = (0..=u8::MAX).collect();
            let encoded = table.encode(&input, 0, 0);
            let mut decoded = Vec::new();
            let mut hints = [0; 4];
            let mut count = 0;
            table
                .decode(&encoded, &mut decoded, &mut hints, &mut count)
                .unwrap();
            assert_eq!(decoded, input, "mode {mode}");
            assert_eq!(count, 0, "mode {mode} left a partial clue");
        }
    }
}
