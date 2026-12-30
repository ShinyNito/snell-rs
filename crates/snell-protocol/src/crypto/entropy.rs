use crate::{Error, Result};

pub trait Entropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<()>;
}

/// Operating-system CSPRNG via `aws-lc-rs`.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<()> {
        aws_lc_rs::rand::fill(buf).map_err(|_| Error::Entropy)
    }
}

/// Repeats a single byte. Deterministic and unbounded; for tests and benches.
#[derive(Clone, Copy, Debug)]
pub struct RepeatEntropy {
    pub byte: u8,
}

impl Entropy for RepeatEntropy {
    fn fill(&mut self, buf: &mut [u8]) -> Result<()> {
        buf.fill(self.byte);
        Ok(())
    }
}

/// Deterministic entropy for tests. Exhausts after the supplied bytes.
pub struct SequenceEntropy<'a> {
    bytes: &'a [u8],
}

impl<'a> SequenceEntropy<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }
}

impl Entropy for SequenceEntropy<'_> {
    fn fill(&mut self, buf: &mut [u8]) -> Result<()> {
        let (head, rest) = self
            .bytes
            .split_at_checked(buf.len())
            .ok_or(Error::EntropyExhausted)?;
        buf.copy_from_slice(head);
        self.bytes = rest;
        Ok(())
    }
}
