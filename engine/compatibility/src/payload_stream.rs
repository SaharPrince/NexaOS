//! Bounded streaming payload staging and digest-verification boundary.
//!
//! This module computes SHA-256 and bounds streamed payload staging. It does
//! not authenticate release metadata or install packages. The caller must
//! obtain ReleasePackage from a TUF-authorized target. The low-level API writes
//! to a caller-owned private sink; the transactional API additionally requires
//! the sink to discard partial data on every failure and commit only after the
//! digest and exact length have been verified.

use crate::release_manifest::ReleasePackage;
use sha2::{Digest, Sha256};
use std::fmt;
use std::io::{self, Read, Write};

/// Fixed upper bound on memory used for streaming payload transfer.
pub const PAYLOAD_STREAM_BUFFER_BYTES: usize = 64 * 1024;

/// Adapter for a SHA-256 implementation. Production code should use
/// Sha256DigestAccumulator rather than supplying an unreviewed implementation.
pub trait Sha256Accumulator {
    /// Add the exact bytes successfully read from the source stream.
    fn update(&mut self, bytes: &[u8]);

    /// Finalize and return the raw 32-byte SHA-256 digest.
    fn finalize(self) -> [u8; 32];
}

/// Production SHA-256 accumulator backed by the RustCrypto `sha2` crate.
#[derive(Default)]
pub struct Sha256DigestAccumulator(Sha256);

impl Sha256DigestAccumulator {
    pub fn new() -> Self {
        Self(Sha256::new())
    }
}

impl Sha256Accumulator for Sha256DigestAccumulator {
    fn update(&mut self, bytes: &[u8]) {
        Digest::update(&mut self.0, bytes);
    }

    fn finalize(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

/// Production entry point that always uses the built-in SHA-256 implementation.
pub fn stream_verify_and_stage_sha256<R, W>(
    source: &mut R,
    staging: &mut W,
    package: &ReleasePackage,
    max_payload_bytes: u64,
) -> Result<u64, PayloadStreamError>
where
    R: Read,
    W: Write,
{
    stream_verify_and_stage(
        source,
        staging,
        package,
        max_payload_bytes,
        Sha256DigestAccumulator::new(),
    )
}

#[derive(Debug)]
pub enum PayloadStreamError {
    InvalidExpectedDigest,
    EmptyPayload,
    ExceedsConfiguredLimit {
        declared: u64,
        limit: u64,
    },
    Truncated {
        expected: u64,
        observed: u64,
    },
    TrailingBytes {
        expected: u64,
    },
    DigestMismatch,
    Io(io::Error),
    StagingDiscardFailed {
        operation: Box<PayloadStreamError>,
        discard: io::Error,
    },
}

impl fmt::Display for PayloadStreamError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidExpectedDigest => write!(
                formatter,
                "expected SHA-256 digest is not 64 lowercase hexadecimal characters"
            ),
            Self::EmptyPayload => write!(
                formatter,
                "zero-length payloads are not valid release packages"
            ),
            Self::ExceedsConfiguredLimit { declared, limit } => write!(
                formatter,
                "declared payload size {declared} exceeds configured limit {limit}"
            ),
            Self::Truncated { expected, observed } => write!(
                formatter,
                "payload ended early: expected {expected} bytes, received {observed}"
            ),
            Self::TrailingBytes { expected } => write!(
                formatter,
                "payload contains bytes beyond the authenticated length of {expected}"
            ),
            Self::DigestMismatch => write!(
                formatter,
                "streamed payload SHA-256 does not match the authenticated release digest"
            ),
            Self::Io(error) => write!(formatter, "payload staging I/O failed: {error}"),
            Self::StagingDiscardFailed { operation, discard } => write!(
                formatter,
                "payload staging failed ({operation}) and the staging sink could not be discarded ({discard})"
            ),
        }
    }
}

impl std::error::Error for PayloadStreamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::StagingDiscardFailed { discard, .. } => Some(discard),
            _ => None,
        }
    }
}

impl From<io::Error> for PayloadStreamError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Stream exactly the package's declared number of bytes into a private staging
/// sink, calculate SHA-256 incrementally, and flush only after the digest matches.
///
/// This low-level API cannot discard a partially written sink. Callers that need
/// failure cleanup should prefer stream_verify_and_stage_transactional_sha256.
///
/// The package metadata MUST already have been authenticated through the
/// TUF-authorized release-manifest target. max_payload_bytes MUST come from
/// trusted local product policy, not from the candidate package. The hasher MUST
/// be backed by a reviewed SHA-256 implementation. The sink MUST be a newly
/// created, private staging object that is not visible to applications or launch
/// code. The source MUST enforce a finite read timeout: the final trailing-byte
/// check waits for EOF, and a generic `Read` implementation cannot impose a
/// deadline itself.
///
/// This function writes bytes before the final digest is known. If it returns
/// any error, the caller MUST discard the entire staging object. A successful
/// return means only that the supplied streaming hasher reported the expected
/// digest and the exact byte length was received; it does not perform TUF
/// verification, filesystem identity checks, archive validation, or install.
pub fn stream_verify_and_stage<R, W, H>(
    source: &mut R,
    staging: &mut W,
    package: &ReleasePackage,
    max_payload_bytes: u64,
    mut hasher: H,
) -> Result<u64, PayloadStreamError>
where
    R: Read,
    W: Write,
    H: Sha256Accumulator,
{
    validate_expected_digest(&package.sha256)?;
    if package.size_bytes == 0 {
        return Err(PayloadStreamError::EmptyPayload);
    }
    if package.size_bytes > max_payload_bytes {
        return Err(PayloadStreamError::ExceedsConfiguredLimit {
            declared: package.size_bytes,
            limit: max_payload_bytes,
        });
    }

    let mut buffer = [0u8; PAYLOAD_STREAM_BUFFER_BYTES];
    let mut observed = 0u64;

    while observed < package.size_bytes {
        let remaining = package.size_bytes - observed;
        let request = remaining.min(buffer.len() as u64) as usize;
        let count = read_retry(source, &mut buffer[..request])?;
        if count == 0 {
            return Err(PayloadStreamError::Truncated {
                expected: package.size_bytes,
                observed,
            });
        }

        staging.write_all(&buffer[..count])?;
        hasher.update(&buffer[..count]);
        observed += count as u64;
    }

    // Do not silently accept a longer stream than the TUF-authorized target.
    let mut extra = [0u8; 1];
    if read_retry(source, &mut extra)? != 0 {
        return Err(PayloadStreamError::TrailingBytes {
            expected: package.size_bytes,
        });
    }

    let actual_digest = encode_lower_hex(&hasher.finalize());
    if actual_digest != package.sha256 {
        return Err(PayloadStreamError::DigestMismatch);
    }

    staging.flush()?;
    Ok(observed)
}

/// A staging sink that can atomically publish verified bytes or discard them.
///
/// Implementations must keep staged bytes private until commit succeeds. commit
/// must publish atomically; if commit returns an error, the payload must remain
/// unpublished so the wrapper can still discard it. discard must remove all
/// staged bytes and leave no application-visible payload. A filesystem
/// implementation should use a private same-filesystem temporary object and
/// descriptor-relative operations.
pub trait TransactionalPayloadSink: Write {
    /// Atomically publish the staged payload after verification succeeds.
    fn commit(&mut self) -> io::Result<()>;

    /// Remove all staged bytes. Must be safe to call after any partial write.
    fn discard(&mut self) -> io::Result<()>;
}

/// Verify a payload using the built-in SHA-256 implementation and enforce
/// commit-or-discard semantics for a transactional staging sink.
pub fn stream_verify_and_stage_transactional_sha256<R, S>(
    source: &mut R,
    staging: &mut S,
    package: &ReleasePackage,
    max_payload_bytes: u64,
) -> Result<u64, PayloadStreamError>
where
    R: Read,
    S: TransactionalPayloadSink,
{
    let result = stream_verify_and_stage_sha256(source, staging, package, max_payload_bytes);
    match result {
        Ok(bytes) => match staging.commit() {
            Ok(()) => Ok(bytes),
            Err(error) => discard_after_failure(staging, PayloadStreamError::Io(error)),
        },
        Err(error) => discard_after_failure(staging, error),
    }
}

fn discard_after_failure<S: TransactionalPayloadSink>(
    staging: &mut S,
    operation: PayloadStreamError,
) -> Result<u64, PayloadStreamError> {
    match staging.discard() {
        Ok(()) => Err(operation),
        Err(discard) => Err(PayloadStreamError::StagingDiscardFailed {
            operation: Box::new(operation),
            discard,
        }),
    }
}

fn read_retry<R: Read>(source: &mut R, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        match source.read(buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

fn validate_expected_digest(value: &str) -> Result<(), PayloadStreamError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(PayloadStreamError::InvalidExpectedDigest);
    }
    Ok(())
}

fn encode_lower_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(64);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    // Deliberately non-cryptographic test double. It exercises streaming
    // boundaries only and MUST NOT be used by production callers.
    #[derive(Default)]
    struct TestAccumulator(u8);

    impl Sha256Accumulator for TestAccumulator {
        fn update(&mut self, bytes: &[u8]) {
            for byte in bytes {
                self.0 = self.0.wrapping_add(*byte);
            }
        }

        fn finalize(self) -> [u8; 32] {
            [self.0; 32]
        }
    }

    fn package(size_bytes: u64, digest: String) -> ReleasePackage {
        ReleasePackage {
            id: "test-runtime".into(),
            version: "1.0.0".into(),
            architecture: crate::release_manifest::ReleaseArchitecture::Amd64,
            size_bytes,
            sha256: digest,
            dependencies: vec![],
            sbom_ref: "sbom:test".into(),
            provenance_ref: "provenance:test".into(),
        }
    }

    fn test_digest(bytes: &[u8]) -> String {
        let mut accumulator = TestAccumulator::default();
        accumulator.update(bytes);
        encode_lower_hex(&accumulator.finalize())
    }

    #[derive(Default)]
    struct TransactionalMemorySink {
        bytes: Vec<u8>,
        committed: bool,
        discarded: bool,
        fail_commit: bool,
        fail_discard: bool,
    }

    impl Write for TransactionalMemorySink {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl TransactionalPayloadSink for TransactionalMemorySink {
        fn commit(&mut self) -> io::Result<()> {
            if self.fail_commit {
                return Err(io::Error::other("simulated commit failure"));
            }
            self.committed = true;
            Ok(())
        }

        fn discard(&mut self) -> io::Result<()> {
            if self.fail_discard {
                return Err(io::Error::other("simulated discard failure"));
            }
            self.bytes.clear();
            self.discarded = true;
            Ok(())
        }
    }

    #[test]
    fn transactional_sink_commits_only_after_real_digest_verification() {
        let bytes = b"transactional release payload";
        let mut hasher = Sha256DigestAccumulator::new();
        hasher.update(bytes);
        let package = package(bytes.len() as u64, encode_lower_hex(&hasher.finalize()));
        let mut source = Cursor::new(bytes);
        let mut staging = TransactionalMemorySink::default();

        assert_eq!(
            stream_verify_and_stage_transactional_sha256(&mut source, &mut staging, &package, 1024,)
            .unwrap(),
            bytes.len() as u64
        );
        assert!(staging.committed);
        assert!(!staging.discarded);
        assert_eq!(staging.bytes, bytes);
    }

    #[test]
    fn transactional_sink_discards_partial_bytes_after_truncation() {
        let bytes = b"short payload";
        let mut hasher = Sha256DigestAccumulator::new();
        hasher.update(bytes);
        let package = package(
            bytes.len() as u64 + 1,
            encode_lower_hex(&hasher.finalize()),
        );
        let mut source = Cursor::new(bytes);
        let mut staging = TransactionalMemorySink::default();

        assert!(matches!(
            stream_verify_and_stage_transactional_sha256(
                &mut source,
                &mut staging,
                &package,
                1024,
            ),
            Err(PayloadStreamError::Truncated { .. })
        ));
        assert!(staging.discarded);
        assert!(!staging.committed);
        assert!(staging.bytes.is_empty());
    }

    #[test]
    fn transactional_sink_discards_bytes_after_digest_mismatch() {
        let bytes = b"untrusted payload";
        let package = package(bytes.len() as u64, "00".repeat(32));
        let mut source = Cursor::new(bytes);
        let mut staging = TransactionalMemorySink::default();

        assert!(matches!(
            stream_verify_and_stage_transactional_sha256(&mut source, &mut staging, &package, 1024,),
            Err(PayloadStreamError::DigestMismatch)
        ));
        assert!(staging.discarded);
        assert!(!staging.committed);
        assert!(staging.bytes.is_empty());
    }

    #[test]
    fn transactional_sink_discards_bytes_after_commit_failure() {
        let bytes = b"verified but unpublishable";
        let mut hasher = Sha256DigestAccumulator::new();
        hasher.update(bytes);
        let package = package(bytes.len() as u64, encode_lower_hex(&hasher.finalize()));
        let mut source = Cursor::new(bytes);
        let mut staging = TransactionalMemorySink {
            fail_commit: true,
            ..TransactionalMemorySink::default()
        };

        assert!(matches!(
            stream_verify_and_stage_transactional_sha256(&mut source, &mut staging, &package, 1024,),
            Err(PayloadStreamError::Io(_))
        ));
        assert!(staging.discarded);
        assert!(!staging.committed);
        assert!(staging.bytes.is_empty());
    }

    #[test]
    fn reports_when_failed_staging_cannot_be_discarded() {
        let bytes = b"mismatch";
        let package = package(bytes.len() as u64, "00".repeat(32));
        let mut source = Cursor::new(bytes);
        let mut staging = TransactionalMemorySink {
            fail_discard: true,
            ..TransactionalMemorySink::default()
        };

        assert!(matches!(
            stream_verify_and_stage_transactional_sha256(&mut source, &mut staging, &package, 1024,),
            Err(PayloadStreamError::StagingDiscardFailed {
                operation,
                ..
            }) if matches!(*operation, PayloadStreamError::DigestMismatch)
        ));
        assert!(!staging.committed);
    }

    #[test]
    fn production_hasher_matches_the_sha256_known_answer_vector() {
        let mut hasher = Sha256DigestAccumulator::new();
        hasher.update(b"abc");
        assert_eq!(
            encode_lower_hex(&hasher.finalize()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn production_stream_entry_point_verifies_real_sha256() {
        let bytes = b"abc";
        let package = package(
            bytes.len() as u64,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into(),
        );
        let mut source = Cursor::new(bytes);
        let mut staging = Vec::new();
        assert_eq!(
            stream_verify_and_stage_sha256(&mut source, &mut staging, &package, 1024).unwrap(),
            3
        );
        assert_eq!(staging, bytes);
    }

    #[test]
    fn streams_exact_bytes_and_flushes_after_digest_match() {
        let bytes = b"nexaos payload";
        let package = package(bytes.len() as u64, test_digest(bytes));
        let mut source = Cursor::new(bytes);
        let mut staging = Vec::new();

        let copied = stream_verify_and_stage(
            &mut source,
            &mut staging,
            &package,
            1024,
            TestAccumulator::default(),
        )
        .unwrap();

        assert_eq!(copied, bytes.len() as u64);
        assert_eq!(staging.as_slice(), &bytes[..]);
    }

    struct InterruptOnce<R> {
        inner: R,
        interrupted: bool,
    }

    impl<R: Read> Read for InterruptOnce<R> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            self.inner.read(buffer)
        }
    }

    #[test]
    fn retries_interrupted_source_reads() {
        let bytes = b"interrupted then successful";
        let package = package(bytes.len() as u64, test_digest(bytes));
        let mut source = InterruptOnce {
            inner: Cursor::new(bytes),
            interrupted: false,
        };
        let mut staging = Vec::new();

        let copied = stream_verify_and_stage(
            &mut source,
            &mut staging,
            &package,
            1024,
            TestAccumulator::default(),
        )
        .unwrap();

        assert_eq!(copied, bytes.len() as u64);
        assert_eq!(staging.as_slice(), &bytes[..]);
        assert!(source.interrupted);
    }

    #[test]
    fn rejects_early_eof() {
        let package = package(20, "00".repeat(32));
        let mut source = Cursor::new(b"short".as_slice());
        let mut staging = Vec::new();

        assert!(matches!(
            stream_verify_and_stage(
                &mut source,
                &mut staging,
                &package,
                1024,
                TestAccumulator::default()
            ),
            Err(PayloadStreamError::Truncated {
                expected: 20,
                observed: 5
            })
        ));
    }

    #[test]
    fn rejects_trailing_bytes() {
        let bytes = b"payload-plus-extra";
        let expected = b"payload";
        let package = package(expected.len() as u64, test_digest(expected));
        let mut source = Cursor::new(bytes);
        let mut staging = Vec::new();

        assert!(matches!(
            stream_verify_and_stage(
                &mut source,
                &mut staging,
                &package,
                1024,
                TestAccumulator::default()
            ),
            Err(PayloadStreamError::TrailingBytes { expected: 7 })
        ));
    }

    #[test]
    fn rejects_declared_size_above_configured_limit_before_reading() {
        let bytes = b"payload";
        let package = package(bytes.len() as u64, test_digest(bytes));
        let mut source = Cursor::new(bytes.as_slice());
        let mut staging = Vec::new();

        assert!(matches!(
            stream_verify_and_stage(
                &mut source,
                &mut staging,
                &package,
                3,
                TestAccumulator::default()
            ),
            Err(PayloadStreamError::ExceedsConfiguredLimit {
                declared: 7,
                limit: 3
            })
        ));
        assert!(staging.is_empty());
        assert_eq!(source.position(), 0);
    }

    #[test]
    fn rejects_digest_mismatch_without_successful_flush() {
        let bytes = b"payload";
        let package = package(bytes.len() as u64, "00".repeat(32));
        let mut source = Cursor::new(bytes);
        let mut staging = Vec::new();

        assert!(matches!(
            stream_verify_and_stage(
                &mut source,
                &mut staging,
                &package,
                1024,
                TestAccumulator::default()
            ),
            Err(PayloadStreamError::DigestMismatch)
        ));
        // Partial bytes can exist in the private sink; callers must discard it.
        assert_eq!(staging.as_slice(), &bytes[..]);
    }

    #[test]
    fn rejects_empty_payload_before_reading() {
        let package = package(0, "00".repeat(32));
        let mut source = Cursor::new(b"x".as_slice());
        let mut staging = Vec::new();

        assert!(matches!(
            stream_verify_and_stage(
                &mut source,
                &mut staging,
                &package,
                1024,
                TestAccumulator::default()
            ),
            Err(PayloadStreamError::EmptyPayload)
        ));
        assert!(staging.is_empty());
        assert_eq!(source.position(), 0);
    }

    #[test]
    fn rejects_noncanonical_expected_digest_before_reading() {
        let package = package(1, "A".repeat(64));
        let mut source = Cursor::new(b"x".as_slice());
        let mut staging = Vec::new();

        assert!(matches!(
            stream_verify_and_stage(
                &mut source,
                &mut staging,
                &package,
                1024,
                TestAccumulator::default()
            ),
            Err(PayloadStreamError::InvalidExpectedDigest)
        ));
        assert!(staging.is_empty());
        assert_eq!(source.position(), 0);
    }
}
