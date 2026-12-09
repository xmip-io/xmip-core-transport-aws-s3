//! Both ends of one S3 exchange on this machine (ADR-0051): a [`Session`]
//! at an ephemeral local port takes the one object a transport puts in its
//! bucket, and the object it stored is what came back.
//!
//! [`Session`]: crate::Session

use std::net::TcpListener;

use net::Endpoint;
use transport::error::{Result, protocol_error};
use transport::listening::Listening;
use transport::loopback::{FarEnd, LOOPBACK_TIMEOUT, Loopback};
use transport::{ArrivalIdentity, Configured, Transport, socket};

use crate::{Event, S3Transport};

/// What the loopback pair agrees on: one bucket, one object put there, one
/// access key ID in one region that the near end signs as.
const LOOPBACK_BUCKET: &str = "probe";
const LOOPBACK_OBJECT: &str = "probe.bin";
const LOOPBACK_REGION: &str = "eu-north-1";
const LOOPBACK_ACCESS_KEY: &str = "AKIDPROBE";

impl S3Transport {
    /// Both ends on this machine: an ephemeral local port, one access key
    /// ID the near end signs as, the loopback timeout. The far end takes
    /// every request until it is handed what admits one
    /// ([`S3Transport::admitting`]).
    #[must_use]
    pub fn loopback() -> Self {
        Self::new("http://127.0.0.1:0", LOOPBACK_REGION, LOOPBACK_BUCKET)
            .with_access_key(LOOPBACK_ACCESS_KEY)
            .timing_out_after(LOOPBACK_TIMEOUT)
    }
}

impl Loopback for S3Transport {
    fn arrival_identity(&self) -> ArrivalIdentity {
        ArrivalIdentity::Unnamed(
            "an object names no sender: the bucket it was taken from is in its origin",
        )
    }

    /// A bound session waiting for its one store. S3 opens a connection per
    /// call, so the session serves one request at a time until one stored.
    fn far_end(&self) -> Result<Box<dyn FarEnd>> {
        let mut session = self.session();
        Ok(Box::new(Listening::new(
            move |listener: &TcpListener| loop {
                match session.serve_one(listener)? {
                    Event::Stored(arrived) => return Ok(arrived),
                    Event::Refused(code) => {
                        return Err(protocol_error(format!("the session refused: {code}")));
                    }
                    _ => {}
                }
            },
            socket::bind_tcp(&Endpoint::parse(&self.endpoint)?.address())?,
        )))
    }

    /// Put the payload as one object, from a fresh near end signing as
    /// this transport does, at the endpoint on `address`.
    fn send_to(&self, address: &str, payload: &[u8]) -> Result<()> {
        let near = Self {
            endpoint: format!("http://{address}"),
            ..self.clone()
        };
        near.send(LOOPBACK_OBJECT, payload)
    }
}
