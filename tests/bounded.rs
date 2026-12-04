//! A Message many times a chunk's size is stored by a `PUT` signed with
//! its payload's SHA-256: the Message is read from its start twice, once to
//! hash it and once as it is sent, it arrives whole and in order under the
//! hash it was signed with, and what the send held stays a few pieces of
//! it, whatever its length (open problem 38, 2026-12-02; the runtime's byte
//! budget charges a send that streams six chunks, not the Message).
//!
//! One test in a program of its own: the allocator's count is the whole
//! process's, so nothing runs beside it.

use transport::loopback::LOOPBACK_TIMEOUT;
use transport::made::Made;
use transport::{Configured, Transport};
use xmip_core_transport_aws_s3::S3Transport;

#[global_allocator]
static HELD: xcore::held::Counted = xcore::held::Counted;

/// The Message stored: 16 MiB.
const LENGTH: u64 = 16 * 1024 * 1024;

/// What the send, its connection and the far end may hold together,
/// however long the Message: a few pieces and their buffers.
const BOUND: usize = 1024 * 1024;

#[test]
fn a_message_far_larger_than_a_chunk_is_hashed_then_put_as_it_is_read_in_bounded_memory() {
    let sent = http::fixture::sent(LENGTH, |address, outgoing| {
        let transport = S3Transport::new(format!("http://{address}"), "eu-north-1", "orders")
            .with_access_key("AKIDBOUNDED")
            .timing_out_after(LOOPBACK_TIMEOUT);
        assert!(!transport.sending().gathered(), "{:?}", transport.sending());
        transport.send_from("in/large.edi", outgoing)
    });
    println!(
        "aws-s3: {LENGTH} bytes put, {} bytes held at most",
        sent.held
    );
    let drained = &sent.drained;
    let (length, digest) = Made::digest(LENGTH);
    assert_eq!(
        (drained.length, drained.digest),
        (length, digest),
        "whole and in order"
    );
    assert_eq!(
        drained.request.header_value("x-amz-content-sha256"),
        Some(codec::hex::encode(&digest).as_str()),
        "carrying the hash of what was sent, which a signature signs"
    );
    assert_eq!(sent.opens, 2, "read once to hash it and once to send it");
    assert!(
        sent.held < BOUND,
        "{} bytes held while {LENGTH} were sent",
        sent.held
    );
}
