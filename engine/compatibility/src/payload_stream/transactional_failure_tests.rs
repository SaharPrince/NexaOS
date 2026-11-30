use super::*;
use std::io::{Cursor, Read};

#[derive(Default)]
struct FailureSink {
    bytes: Vec<u8>,
    discarded: bool,
    fail_write: bool,
    fail_flush: bool,
}

impl Write for FailureSink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.fail_write {
            return Err(io::Error::other("simulated staging write failure"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.fail_flush {
            return Err(io::Error::other("simulated staging flush failure"));
        }
        Ok(())
    }
}
impl TransactionalPayloadSink for FailureSink {
    fn commit(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn discard(&mut self) -> io::Result<()> {
        self.bytes.clear();
        self.discarded = true;
        Ok(())
    }
}

struct ReadFailure {
    inner: Cursor<Vec<u8>>,
    fail_after: usize,
}
impl Read for ReadFailure {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let position = self.inner.position() as usize;
        if position >= self.fail_after {
            return Err(io::Error::other("simulated source read failure"));
        }
        let allowed = self.fail_after - position;
        let request = buffer.len().min(allowed);
        self.inner.read(&mut buffer[..request])
    }
}

fn package(size_bytes: u64, sha256: String) -> ReleasePackage {
    ReleasePackage {
        id: "failure-test".into(),
        version: "1.0.0".into(),
        architecture: crate::release_manifest::ReleaseArchitecture::Amd64,
        size_bytes,
        sha256,
        dependencies: vec![],
        sbom_ref: "sbom:failure-test".into(),
        provenance_ref: "provenance:failure-test".into(),
    }
}

fn valid_package(bytes: &[u8]) -> ReleasePackage {
    let mut digest = Sha256DigestAccumulator::new();
    digest.update(bytes);
    package(bytes.len() as u64, encode_lower_hex(&digest.finalize()))
}

#[test]
fn transactional_sink_discards_after_write_failure() {
    let bytes = b"payload with a failing staging writer";
    let package = valid_package(bytes);
    let mut source = Cursor::new(bytes);
    let mut sink = FailureSink {
        fail_write: true,
        ..FailureSink::default()
    };
    assert!(matches!(
        stream_verify_and_stage_transactional_sha256(&mut source, &mut sink, &package, 1024),
        Err(PayloadStreamError::Io(_))
    ));
    assert!(sink.discarded);
    assert!(sink.bytes.is_empty());
}

#[test]
fn transactional_sink_discards_after_flush_failure() {
    let bytes = b"payload with a failing flush";
    let package = valid_package(bytes);
    let mut source = Cursor::new(bytes);
    let mut sink = FailureSink {
        fail_flush: true,
        ..FailureSink::default()
    };
    assert!(matches!(
        stream_verify_and_stage_transactional_sha256(&mut source, &mut sink, &package, 1024),
        Err(PayloadStreamError::Io(_))
    ));
    assert!(sink.discarded);
    assert!(sink.bytes.is_empty());
}

#[test]
fn transactional_sink_discards_after_source_read_failure() {
    let bytes = b"source fails after a partial read";
    let package = valid_package(bytes);
    let mut source = ReadFailure {
        inner: Cursor::new(bytes.to_vec()),
        fail_after: 7,
    };
    let mut sink = FailureSink::default();
    assert!(matches!(
        stream_verify_and_stage_transactional_sha256(&mut source, &mut sink, &package, 1024),
        Err(PayloadStreamError::Io(_))
    ));
    assert!(sink.discarded);
    assert!(sink.bytes.is_empty());
}

#[test]
fn transactional_sink_discards_after_trailing_bytes() {
    let authenticated = b"exact payload";
    let mut source = Cursor::new([authenticated.as_slice(), b"extra"].concat());
    let package = valid_package(authenticated);
    let mut sink = FailureSink::default();
    assert!(matches!(
        stream_verify_and_stage_transactional_sha256(&mut source, &mut sink, &package, 1024),
        Err(PayloadStreamError::TrailingBytes { expected })
            if expected == authenticated.len() as u64
    ));
    assert!(sink.discarded);
    assert!(sink.bytes.is_empty());
}
