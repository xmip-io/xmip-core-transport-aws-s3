//! The bucket a Receive Location takes objects from, as the capability's
//! one object-store receive and claim reach it (`transport::listed`):
//! listed under the Location's prefix, each object got and deleted as it
//! was listed (`If-Match`), and its claim, `<key>.xmip-claim`, put only
//! where none lies (`If-None-Match: *`, ADR-0024, amendment 2026-11-20).

use std::sync::Arc;

use transport::claim::{Artifact, Claimed, ResourceClaim};
use transport::error::Result;
use transport::listed::{Bucket, Store};

use crate::S3Transport;

impl S3Transport {
    /// The bucket this transport receives from, under its prefix, through
    /// a client of its own (`Client`'s `listed::Buckets`).
    ///
    /// # Errors
    /// Where the endpoint is not an HTTP URL.
    pub fn bucket(&self) -> Result<Arc<dyn Store>> {
        Ok(Arc::new(Bucket::new(
            self.client()?,
            self.bucket.clone(),
            self.prefix.clone(),
        )))
    }
}

/// One object claimed by its address, `aws-s3://bucket/key`, as a receive
/// claims it.
impl ResourceClaim for S3Transport {
    fn is_available(&self, artifact: &Artifact) -> Result<bool> {
        self.claims.is_available(&*self.bucket()?, artifact)
    }

    fn claim(&self, artifact: &Artifact) -> Result<Claimed> {
        self.claims.claim(&*self.bucket()?, artifact)
    }

    fn release(&self, claimed: Claimed) -> Result<()> {
        self.claims.release(&*self.bucket()?, &claimed)
    }
}
