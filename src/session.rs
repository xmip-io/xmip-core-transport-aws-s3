//! The far end: enough of S3 to answer one Location, and what a test or the
//! System Tests put on loopback.
//!
//! Not S3. One session holds objects in memory, admits every request
//! through the admission it is handed — the mechanisms' inward sides
//! behind the gates, built where they are linked, never a signature
//! checked here (`aws::signing::admitted`; ADR-0068) — or takes every one
//! where it is handed none, as an open bucket does, and answers the four
//! calls with the shapes S3 answers them — the listing, the object, the
//! error with its code — and holds a `GET` or `DELETE` to its `If-Match`
//! and a `PUT` to its `If-None-Match: *` as S3 does: 404 where a held
//! request finds no object, 412 where the condition does not hold. A
//! Location that needs durability or versions talks to a store through
//! [`crate::Client`].

use std::collections::BTreeMap;
use std::fmt;
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use transport::Taken;
use transport::admit::Admit;
use transport::error::Result;

use crate::client::SERVICE;
use crate::origin;
use crate::xml;
use codec::percent::decode;
use http::server;
use net::http::{Request, Response};

/// What the client did, as [`Session::serve_one`] reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The client listed `prefix` in `bucket`.
    Listed { bucket: String, prefix: String },
    /// The client fetched this object.
    Retrieved(String),
    /// The client stored an object; here is the Stream.
    Stored(Taken),
    /// The client deleted this object.
    Deleted(String),
    /// The client was answered with this S3 error code.
    Refused(String),
}

/// The far end: one region's objects, held in memory.
pub struct Session {
    region: String,
    /// What admits each request, where the session is handed it.
    admit: Option<Arc<dyn Admit>>,
    objects: BTreeMap<String, Vec<u8>>,
    /// Each object's `ETag`: the count of writes this session had made when
    /// it was written, so one written again is tagged anew.
    tags: BTreeMap<String, u64>,
    writes: u64,
    timeout: Option<Duration>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("region", &self.region)
            .field("admitting", &self.admit.is_some())
            .field("objects", &self.objects.len())
            .field("writes", &self.writes)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Answer requests signed for S3 in `region` that `admit` admits; every
    /// request, where it is handed none.
    #[must_use]
    pub fn new(region: &str, admit: Option<Arc<dyn Admit>>) -> Self {
        Self {
            region: region.to_string(),
            admit,
            objects: BTreeMap::new(),
            tags: BTreeMap::new(),
            writes: 0,
            timeout: None,
        }
    }

    /// Give up on a client that stops mid-request after `timeout`.
    #[must_use]
    pub const fn timing_out_after(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Hold these objects, keyed `bucket/key`.
    #[must_use]
    pub fn with_objects(mut self, objects: BTreeMap<String, Vec<u8>>) -> Self {
        for (held, bytes) in objects {
            self.write(held, bytes);
        }
        self
    }

    /// What is held now, keyed `bucket/key`, stores and deletes included.
    #[must_use]
    pub fn objects(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.objects
    }

    /// Accept one connection on `listener`, answer its one request, and say
    /// what it was.
    ///
    /// # Errors
    /// Where the connection could not be accepted, broke, or sent nothing.
    pub fn serve_one(&mut self, listener: &TcpListener) -> Result<Event> {
        // A far end holds no Clock: its one request counts on the
        // operating system's.
        let clock = std::sync::Arc::new(xcore::SystemClock);
        server::serve_one(listener, self.timeout, clock, |request| {
            self.answer(request)
        })
    }

    fn answer(&mut self, request: &Request) -> (Event, Response) {
        let admit = self.admit.as_deref();
        if let Some(failure) = aws::signing::not_admitted(admit, SERVICE, &self.region, request) {
            return refused(403, "SignatureDoesNotMatch", &failure.message);
        }
        let path = decode(&request.path);
        let rest = path.trim_start_matches('/');
        let (bucket, key) = rest.split_once('/').unwrap_or((rest, ""));
        if bucket.is_empty() {
            return refused(400, "InvalidRequest", "a request naming no bucket");
        }
        let held = format!("{bucket}/{key}");
        if let Some(unmet) = self.unmet(&held, request) {
            return unmet;
        }
        match (request.method.as_str(), key.is_empty()) {
            ("GET", true) => self.list(bucket, request),
            ("GET", false) => self.get(bucket, key),
            ("PUT", false) => self.put(bucket, key, &request.body),
            ("DELETE", false) => self.delete(bucket, key),
            _ => refused(405, "MethodNotAllowed", "not one of the four calls"),
        }
    }

    /// The refusal S3 answers where `request`'s condition on `held` does not
    /// hold: `If-Match` on an object that is not there, 404, or that bears
    /// another `ETag`, 412; `If-None-Match: *` on one that is there, 412.
    fn unmet(&self, held: &str, request: &Request) -> Option<(Event, Response)> {
        let tag = self.tags.get(held).map(|written| etag(*written));
        if let Some(wanted) = request.header_value("If-Match") {
            return match tag {
                None => Some(no_such_key()),
                Some(tag) if tag != wanted => Some(precondition_failed()),
                Some(_) => None,
            };
        }
        (request.header_value("If-None-Match") == Some("*") && tag.is_some())
            .then(precondition_failed)
    }

    fn list(&self, bucket: &str, request: &Request) -> (Event, Response) {
        let prefix = request
            .query_value("prefix")
            .unwrap_or_default()
            .to_string();
        let within = format!("{bucket}/");
        let listed: Vec<(String, String)> = self
            .tags
            .iter()
            .filter_map(|(held, written)| {
                let key = held.strip_prefix(&within)?;
                key.starts_with(&prefix)
                    .then(|| (key.to_string(), etag(*written)))
            })
            .collect();
        let response = Response::new(200)
            .header("Content-Type", "application/xml")
            .body(xml::listing(bucket, &prefix, &listed).as_bytes());
        (
            Event::Listed {
                bucket: bucket.to_string(),
                prefix,
            },
            response,
        )
    }

    fn get(&self, bucket: &str, key: &str) -> (Event, Response) {
        match self.objects.get(&format!("{bucket}/{key}")) {
            Some(bytes) => (
                Event::Retrieved(origin(bucket, key)),
                Response::new(200)
                    .header("Content-Type", "application/octet-stream")
                    .body(bytes),
            ),
            None => no_such_key(),
        }
    }

    fn put(&mut self, bucket: &str, key: &str, bytes: &[u8]) -> (Event, Response) {
        let tag = self.write(format!("{bucket}/{key}"), bytes.to_vec());
        (
            Event::Stored(Taken::new(origin(bucket, key), bytes)),
            Response::new(200).header("ETag", &tag),
        )
    }

    /// Hold `bytes` as `held`, tagged anew, and say its `ETag`.
    fn write(&mut self, held: String, bytes: Vec<u8>) -> String {
        self.writes += 1;
        self.tags.insert(held.clone(), self.writes);
        self.objects.insert(held, bytes);
        etag(self.writes)
    }

    fn delete(&mut self, bucket: &str, key: &str) -> (Event, Response) {
        // S3 answers 204 whether or not the key was there.
        let held = format!("{bucket}/{key}");
        self.objects.remove(&held);
        self.tags.remove(&held);
        (Event::Deleted(origin(bucket, key)), Response::new(204))
    }
}

/// The `ETag` of the `written`th write, quoted as S3 quotes one.
fn etag(written: u64) -> String {
    format!("\"{written}\"")
}

fn no_such_key() -> (Event, Response) {
    refused(404, "NoSuchKey", "The specified key does not exist.")
}

fn precondition_failed() -> (Event, Response) {
    refused(
        412,
        "PreconditionFailed",
        "At least one of the pre-conditions you specified did not hold",
    )
}

fn refused(status: u16, code: &str, message: &str) -> (Event, Response) {
    (
        Event::Refused(code.to_string()),
        Response::new(status)
            .header("Content-Type", "application/xml")
            .body(xml::error(code, message).as_bytes()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `request` signed as the stand-in mechanism signs by `secret`
    /// (`transport::stand_in`; ADR-0068).
    fn signed_by(request: Request, secret: &str) -> Request {
        let said = format!("{} {secret}", aws::signing::SCHEME);
        request
            .header("Host", "s3.local")
            .header("Authorization", &said)
    }

    fn signed(request: Request) -> Request {
        signed_by(request, "secret")
    }

    /// A session admitting `AKID` by the stand-in, its secret `secret`.
    fn session() -> Session {
        let gate = http::fixture::admitting(aws::signing::OWN[0], "AKID", "secret");
        Session::new("r", Some(gate))
    }

    #[test]
    fn a_session_handed_no_admission_takes_every_request_and_one_handed_one_admits() {
        let mut open = Session::new("r", None);
        let (_, response) = open.answer(&Request::new("PUT", "/b/k").body(b"x"));
        assert_eq!(response.status, 200, "an open bucket");
        let (event, response) = session().answer(&Request::new("PUT", "/b/k").body(b"x"));
        assert_eq!(event, Event::Refused("SignatureDoesNotMatch".to_string()));
        assert_eq!(response.status, 403);
        assert!(response.text().expect("text").contains("Authorization"));
    }

    #[test]
    fn a_session_answers_in_s3s_shapes_and_refuses_a_bad_signature() {
        let mut session = session();
        let (event, response) = session.answer(&signed(Request::new("PUT", "/b/k").body(b"x")));
        assert_eq!(response.status, 200);
        assert_eq!(
            event,
            Event::Stored(Taken::new("aws-s3://b/k", b"x".to_vec()))
        );
        assert_eq!(response.header_value("ETag"), Some("\"1\""));
        let (_, response) = session.answer(&signed(Request::new("PUT", "/b/k").body(b"x")));
        assert_eq!(
            response.header_value("ETag"),
            Some("\"2\""),
            "written again"
        );
        let (_, response) = session.answer(&signed(Request::new("GET", "/b").query("prefix", "k")));
        let listing = response.text().expect("text");
        let listed = xml::OBJECTS.objects(listing).expect("read");
        assert_eq!(listed, [("k".to_string(), "\"2\"".to_string())]);
        let (_, response) = session.answer(&signed(Request::new("GET", "/b").query("prefix", "z")));
        assert!(!response.text().expect("text").contains("<Key>"));
        let (event, response) = session.answer(&signed(Request::new("DELETE", "/b/k")));
        assert_eq!(
            (event, response.status),
            (Event::Deleted("aws-s3://b/k".to_string()), 204)
        );
        assert!(session.objects().is_empty());
        let other = signed_by(Request::new("GET", "/b/k"), "wrong");
        let (event, response) = session.answer(&other);
        assert_eq!(event, Event::Refused("SignatureDoesNotMatch".to_string()));
        assert_eq!(response.status, 403);
        let (_, response) = session.answer(&signed(Request::new("GET", "/")));
        assert_eq!(response.status, 400);
        let (_, response) = session.answer(&signed(Request::new("POST", "/b/k")));
        assert_eq!(response.status, 405);
    }

    #[test]
    fn a_session_holds_a_request_to_its_condition_as_s3_does() {
        let mut session = session();
        let held = |method: &str, header: &str, value: &str| {
            signed(Request::new(method, "/b/k").header(header, value))
        };
        let (event, response) = session.answer(&held("GET", "If-Match", "\"1\""));
        assert_eq!(
            (event, response.status),
            (Event::Refused("NoSuchKey".into()), 404)
        );
        let (_, response) = session.answer(&held("DELETE", "If-Match", "\"1\""));
        assert_eq!(response.status, 404, "nothing there to hold to");
        let (_, response) = session.answer(&held("PUT", "If-None-Match", "*"));
        assert_eq!(response.status, 200, "nothing there, so stored");
        let (event, response) = session.answer(&held("PUT", "If-None-Match", "*"));
        let failed = (Event::Refused("PreconditionFailed".into()), 412);
        assert_eq!((event, response.status), failed, "there already");
        let (_, response) = session.answer(&held("GET", "If-Match", "\"2\""));
        assert_eq!(response.status, 412, "another ETag");
        let (_, response) = session.answer(&held("DELETE", "If-Match", "\"2\""));
        assert_eq!(response.status, 412, "another ETag");
        let (_, response) = session.answer(&held("GET", "If-Match", "\"1\""));
        assert_eq!(response.body, b"", "the one stored, read as listed");
        let (event, response) = session.answer(&held("DELETE", "If-Match", "\"1\""));
        assert_eq!(
            (event, response.status),
            (Event::Deleted("aws-s3://b/k".into()), 204)
        );
        assert!(session.objects().is_empty());
    }
}
