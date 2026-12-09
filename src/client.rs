//! Xmip's side: the calls a Location and an archive make, each one signed
//! request over one connection.
//!
//! Path-style addressing — `/bucket/key` at one endpoint — because it is
//! what every S3-compatible store speaks and what a private endpoint
//! without wildcard DNS can serve; virtual-hosted style is the same request
//! with the bucket moved into the host.
//!
//! A receive's get and delete hold to the `ETag` the listing gave
//! (`If-Match`), and a receive's claim and an archive's put write only
//! where nothing is (`If-None-Match: *`), so none reads, deletes nor
//! writes over an object written since. What S3 answers a condition is read from the
//! status before the answer is judged: AWS, *`GetObject`*, *`DeleteObject`*
//! and *`PutObject`* (docs.aws.amazon.com/AmazonS3/latest/API/
//! `API_GetObject.html`, `API_DeleteObject.html`, `API_PutObject.html`), and
//! *How to perform conditional deletes* (docs.aws.amazon.com/AmazonS3/
//! latest/userguide/conditional-deletes.html), which general purpose
//! buckets take since 2025-09-16 (aws.amazon.com/about-aws/whats-new/
//! 2025/09/amazon-s3-conditional-deletes-s3-general-purpose-buckets).

use std::fmt;
use std::time::Duration;

use transport::error::{Result, protocol_error};
use transport::listed::AsListed;
use transport::{Outgoing, Presenting};

use aws::signing::{self, Signer};
use codec::percent::encode;
use http::endpoint::{Connections, Offer};
use http::status;
use net::Endpoint;
use net::http::{Request, Response};

/// The service both ends of S3 sign and admit a request for, the scope's
/// second half beside the region.
pub const SERVICE: &str = "s3";

/// One S3 endpoint as a Location or an archive speaks to it, each request
/// signed.
pub struct Client {
    endpoint: Endpoint,
    signer: Signer,
    timeout: Option<Duration>,
    /// The connections kept to the service, shared with the transport
    /// that made this client.
    connections: Connections,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("endpoint", &self.endpoint)
            .field("signer", &self.signer)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Speak to the S3 endpoint at `endpoint` — `http://host:port` or
    /// `https://host:port` — in `region`, each request signed by the
    /// identity `presenting` holds, the secret read as it is signed, for
    /// `access_key` where it is the Location's own secret; unsigned where
    /// none is handed. The payload hash travels in `x-amz-content-sha256`,
    /// which S3 asks for.
    ///
    /// # Errors
    /// Where `endpoint` is not an HTTP URL.
    pub fn new(
        endpoint: &str,
        region: &str,
        access_key: &str,
        presenting: Option<Presenting>,
    ) -> Result<Self> {
        let endpoint = Endpoint::parse(endpoint)?;
        let signer = http::signed::Signer::new(presenting, access_key, &endpoint, "aws-s3");
        Ok(Self {
            signer: Signer::new(SERVICE, region, signer).hashing_payload_in_header(),
            endpoint,
            timeout: None,
            connections: Connections::new(),
        })
    }

    /// Give up on an endpoint that stops answering after `timeout`.
    #[must_use]
    pub const fn timing_out_after(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Keep connections among `connections`, which the transport holds
    /// across every client it makes.
    #[must_use]
    pub fn sharing(mut self, connections: Connections) -> Self {
        self.connections = connections;
        self
    }

    /// The keys under `prefix` in `bucket`, each with its `ETag`, as many
    /// as one listing carries — a thousand — so a fuller prefix is taken a
    /// thousand at a time.
    ///
    /// # Errors
    /// Where the endpoint refused, could not be reached, or did not answer
    /// with a listing naming each key's `ETag`.
    pub fn list(&self, bucket: &str, prefix: &str) -> Result<Vec<(String, String)>> {
        let request = Request::new("GET", format!("/{}", encode(bucket, false)))
            .query("list-type", "2")
            .query("prefix", prefix);
        crate::xml::OBJECTS.objects(self.call(request)?.text()?)
    }

    /// The object at `key` in `bucket`, or `None` where there is none.
    ///
    /// # Errors
    /// Where the endpoint refused or could not be reached.
    pub fn get(&self, bucket: &str, key: &str) -> Result<Option<Vec<u8>>> {
        let answer = self.answer(Request::new("GET", object(bucket, key)))?;
        if answer.status == NOT_FOUND {
            return Ok(None);
        }
        judge(answer).map(|held| Some(held.body))
    }

    /// The object at `key` in `bucket` while it bears `etag`, the `ETag` a
    /// listing gave it: `GET` with `If-Match`, which S3 answers 412 where
    /// the object was written since and 404 where it was deleted, both
    /// [`AsListed::Changed`] (`API_GetObject.html`).
    ///
    /// # Errors
    /// Where the endpoint refused or could not be reached.
    pub fn get_as_listed(&self, bucket: &str, key: &str, etag: &str) -> Result<AsListed<Vec<u8>>> {
        let request = Request::new("GET", object(bucket, key)).header("If-Match", etag);
        Ok(match as_listed(self.answer(request)?, READ_CHANGED)? {
            AsListed::Held(answer) => AsListed::Held(answer.body),
            AsListed::Changed => AsListed::Changed,
        })
    }

    /// Delete the object at `key` in `bucket` while it bears `etag`, the
    /// `ETag` a listing gave it: `DELETE` with `If-Match`. S3 answers 412
    /// where the object was written since, 404 where a delete got there
    /// first and 409 where a `PUT` or `DELETE` completed while this one
    /// was being judged, each [`AsListed::Changed`], with nothing deleted
    /// (`conditional-deletes.html`). The condition asks for `s3:GetObject`
    /// beside `s3:DeleteObject`.
    ///
    /// # Errors
    /// Where the endpoint refused or could not be reached.
    pub fn delete_as_listed(&self, bucket: &str, key: &str, etag: &str) -> Result<AsListed<()>> {
        let request = Request::new("DELETE", object(bucket, key)).header("If-Match", etag);
        Ok(match as_listed(self.answer(request)?, DELETE_CHANGED)? {
            AsListed::Held(_) => AsListed::Held(()),
            AsListed::Changed => AsListed::Changed,
        })
    }

    /// Store `body` as the object at `key` in `bucket`, over whatever is
    /// there: a Send Location's put. Signature Version 4 signs the
    /// payload's SHA-256 before the request goes, so the Message is read
    /// twice from its start — once to hash it, once as it is sent — and
    /// held neither time (open problem 38, 2026-12-02).
    ///
    /// # Errors
    /// Where the endpoint refused or could not be reached, or `body` could
    /// not be read.
    pub fn put(&self, bucket: &str, key: &str, body: &Outgoing<'_>) -> Result<()> {
        let payload = signing::payload_hash(body)?;
        judge(self.answer_from(stored(bucket, key), &payload, body)?).map(|_| ())
    }

    /// Store `bytes` as the object at `key` in `bucket` where no object is
    /// there: the `ETag` it was stored with, or `None` where one was there
    /// — `PUT` with `If-None-Match: *`, which S3 answers 412 where an
    /// object is there already, and nothing is written over
    /// (`API_PutObject.html`). A 409 `ConditionalRequestConflict` is a
    /// write that completed while this one was being judged; AWS says retry
    /// the upload, and it is retried once, against what that write left. A
    /// second 409 is a failure worth repeating.
    ///
    /// # Errors
    /// Where the endpoint refused or could not be reached, or stored it
    /// without saying its `ETag`.
    pub fn put_new(&self, bucket: &str, key: &str, bytes: &[u8]) -> Result<Option<String>> {
        let new = || stored(bucket, key).header("If-None-Match", "*").body(bytes);
        let answer = self.answer(new())?;
        let answer = if answer.status == CONFLICT {
            self.answer(new())?
        } else {
            answer
        };
        created(answer)
    }

    fn call(&self, request: Request) -> Result<Response> {
        judge(self.answer(request)?)
    }

    /// What the endpoint answered `request`, signed, with its status not
    /// yet judged: a condition's answer is read from it first.
    fn answer(&self, mut request: Request) -> Result<Response> {
        let body = std::mem::take(&mut request.body);
        let held = Outgoing::held(&body);
        let payload = signing::payload_hash(&held)?;
        self.answer_from(request, &payload, &held)
    }

    /// What the endpoint answered `request`'s head, signed for `payload`,
    /// the SHA-256 of `body`, which is written after it as it is read.
    fn answer_from(
        &self,
        request: Request,
        payload: &str,
        body: &Outgoing<'_>,
    ) -> Result<Response> {
        let signed = self.signer.sign_hashed(
            request.header("Host", &self.endpoint.authority()),
            payload,
            body.length(),
        )?;
        self.connections
            .exchange_from(&self.endpoint, self.timeout, Offer::Http11, &signed, body)
    }
}

/// No such object, or no longer.
const NOT_FOUND: u16 = 404;
/// A write or a delete completed while a conditional one was judged.
const CONFLICT: u16 = 409;
/// The condition did not hold.
const PRECONDITION_FAILED: u16 = 412;
/// What a `GET` held to an `ETag` answers when the object is not the one
/// listed.
const READ_CHANGED: &[u16] = &[PRECONDITION_FAILED, NOT_FOUND];
/// What a `DELETE` held to an `ETag` answers when the object is not the
/// one listed.
const DELETE_CHANGED: &[u16] = &[PRECONDITION_FAILED, NOT_FOUND, CONFLICT];

fn object(bucket: &str, key: &str) -> String {
    format!("/{}/{}", encode(bucket, false), encode(key, true))
}

/// The head of the `PUT` storing an object at `key` in `bucket`, its body
/// the object's bytes.
fn stored(bucket: &str, key: &str) -> Request {
    Request::new("PUT", object(bucket, key)).header("Content-Type", "application/octet-stream")
}

/// The answer to a request held to a listed `ETag`: [`AsListed::Changed`]
/// where its status is one of `changed`, otherwise judged.
fn as_listed(answer: Response, changed: &[u16]) -> Result<AsListed<Response>> {
    if changed.contains(&answer.status) {
        return Ok(AsListed::Changed);
    }
    judge(answer).map(AsListed::Held)
}

/// The `ETag` a `PUT` with `If-None-Match: *` stored its object with:
/// none where one was there already, otherwise judged.
fn created(answer: Response) -> Result<Option<String>> {
    if answer.status == PRECONDITION_FAILED {
        return Ok(None);
    }
    let stored = judge(answer)?;
    let etag = stored.header_value("ETag").map(str::to_string);
    etag.map(Some)
        .ok_or_else(|| protocol_error("S3 stored an object without saying its ETag"))
}

/// A 2xx answer as it is; anything else as a failure naming the status and
/// the code S3 put in the body (`aws::query::code`), retryable where HTTP
/// or S3 says come back: `SlowDown`, and `ConditionalRequestConflict`,
/// which AWS says to retry.
fn judge(response: Response) -> Result<Response> {
    status::judge("S3", response, aws::query::code, |code| {
        code == "SlowDown" || code == "ConditionalRequestConflict"
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{Event, Session};
    use std::assert_matches;
    use std::sync::Arc;
    use transport::secured::Kept;
    use transport::socket;
    use xcore::SecretKind;

    /// A session answering `requests` signed requests on its own thread,
    /// admitting by the stand-in mechanism, and a client presenting the
    /// secret it holds by the stand-in (ADR-0068).
    fn both_ends(requests: usize) -> (Client, std::thread::JoinHandle<(Session, Vec<Event>)>) {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let (kept, secret) = (Arc::new(Kept::default()), Kept::drawn());
        kept.set("partner-x.s3", SecretKind::Password, &secret);
        let gate = http::fixture::admitting(signing::OWN[0], "AKID", &secret);
        let far_end = std::thread::spawn(move || {
            let mut session =
                Session::new("eu-north-1", Some(gate)).timing_out_after(Duration::from_secs(2));
            let events: Vec<Event> = (0..requests)
                .map(|_| session.serve_one(&listener).expect("served"))
                .collect();
            (session, events)
        });
        let presenting = kept.presenting_in("partner-x.s3", signing::OWN);
        let endpoint = format!("http://{address}");
        let client = Client::new(&endpoint, "eu-north-1", "AKID", Some(presenting))
            .expect("endpoint")
            .timing_out_after(Duration::from_secs(2));
        (client, far_end)
    }

    /// What a request held to an `ETag` said, `None` where S3 answered it
    /// changed, in a shape a test compares.
    fn held<T>(said: Result<AsListed<T>>) -> Result<Option<T>> {
        said.map(|said| match said {
            AsListed::Held(it) => Some(it),
            AsListed::Changed => None,
        })
    }

    #[test]
    fn the_calls_reach_a_session_and_come_back_shaped_as_s3_shapes_them() {
        let (client, far_end) = both_ends(7);
        for (key, bytes) in [("in/a b.edi", b"UNA"), ("out/c.edi", b"UNB")] {
            client
                .put("orders", key, &Outgoing::held(bytes))
                .expect("put");
        }
        let listed = client.list("orders", "in/").expect("list");
        assert_eq!(
            listed,
            vec![("in/a b.edi".to_string(), "\"1\"".to_string())],
            "the first object written"
        );
        let tag = &listed[0].1;
        assert_eq!(
            client.get("orders", "in/a b.edi").expect("get"),
            Some(b"UNA".to_vec())
        );
        let read = held(client.get_as_listed("orders", "in/a b.edi", tag));
        assert_eq!(read.expect("get"), Some(b"UNA".to_vec()));
        let deleted = held(client.delete_as_listed("orders", "in/a b.edi", tag));
        assert_eq!(deleted.expect("delete"), Some(()));
        assert_eq!(client.get("orders", "in/a b.edi").expect("get"), None);
        let (session, events) = far_end.join().expect("thread");
        assert_eq!(session.objects().len(), 1);
        assert_matches!(&events[2], Event::Listed { prefix, .. } if prefix == "in/");
        assert_eq!(
            events[3..5],
            [
                Event::Retrieved("aws-s3://orders/in/a b.edi".to_string()),
                Event::Retrieved("aws-s3://orders/in/a b.edi".to_string())
            ]
        );
        assert_eq!(
            events[5],
            Event::Deleted("aws-s3://orders/in/a b.edi".to_string())
        );
        assert_eq!(events[6], Event::Refused("NoSuchKey".to_string()));
    }

    #[test]
    fn a_get_or_delete_held_to_a_stale_etag_finds_it_changed_and_a_new_put_finds_it_there() {
        let (client, far_end) = both_ends(7);
        client
            .put("orders", "in/a.edi", &Outgoing::held(b"first"))
            .expect("put");
        client
            .put("orders", "in/a.edi", &Outgoing::held(b"second"))
            .expect("written again");
        let stale = "\"1\"";
        let read = held(client.get_as_listed("orders", "in/a.edi", stale));
        assert_eq!(read.expect("get"), None, "written again");
        let deleted = held(client.delete_as_listed("orders", "in/a.edi", stale));
        assert_eq!(deleted.expect("delete"), None, "written again");
        let there = client.put_new("orders", "in/a.edi", b"third");
        assert_eq!(there.expect("put"), None, "one is there");
        let read = held(client.get_as_listed("orders", "in/none.edi", stale));
        assert_eq!(read.expect("get"), None, "gone");
        let stored = client.put_new("orders", "in/b.edi", b"new");
        assert_eq!(stored.expect("put").as_deref(), Some("\"3\""), "its ETag");
        let (session, events) = far_end.join().expect("thread");
        assert_eq!(
            session.objects().get("orders/in/a.edi"),
            Some(&b"second".to_vec()),
            "nothing read, deleted or written over"
        );
        assert_eq!(
            events[2..6],
            [
                Event::Refused("PreconditionFailed".to_string()),
                Event::Refused("PreconditionFailed".to_string()),
                Event::Refused("PreconditionFailed".to_string()),
                Event::Refused("NoSuchKey".to_string())
            ]
        );
    }

    #[test]
    fn a_412_404_or_409_is_changed_as_s3_documents_each_and_a_new_put_412_is_there() {
        let said = |status, changed| {
            held(as_listed(Response::new(status), changed)).map(|it| it.map(|a| a.status))
        };
        let read = |status| said(status, READ_CHANGED);
        let delete = |status| said(status, DELETE_CHANGED);
        assert_eq!(read(412).expect("412"), None);
        assert_eq!(read(404).expect("404"), None);
        assert_eq!(read(200).expect("200"), Some(200));
        assert!(read(409).is_err(), "a GET is not documented to answer 409");
        assert_eq!(delete(412).expect("412"), None);
        assert_eq!(delete(404).expect("404"), None);
        assert_eq!(delete(409).expect("409"), None);
        assert_eq!(delete(204).expect("204"), Some(204));
        assert!(delete(503).expect_err("server").retryable);
        assert!(!delete(403).expect_err("forbidden").retryable);
        assert_matches!(created(Response::new(412)), Ok(None));
        let stored = created(Response::new(200).header("ETag", "\"7\""));
        assert_eq!(stored.expect("stored").as_deref(), Some("\"7\""));
        assert!(created(Response::new(200)).is_err(), "stored, ETag unsaid");
        let conflict =
            Response::new(409).body(crate::xml::error("ConditionalRequestConflict", "").as_bytes());
        let failure = created(conflict).expect_err("conflict");
        assert!(failure.retryable, "AWS says retry the upload: {failure}");
    }

    #[test]
    fn a_new_put_meeting_a_conflict_is_sent_once_more() {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let far_end = std::thread::spawn(move || {
            let clock = std::sync::Arc::new(xcore::SystemClock);
            [409, 200].map(|status| {
                http::server::serve_one(
                    &listener,
                    Some(Duration::from_secs(2)),
                    clock.clone(),
                    |r| {
                        let conflict = crate::xml::error("ConditionalRequestConflict", "");
                        let answer = Response::new(status);
                        let answer = if status == 409 {
                            answer.body(conflict.as_bytes())
                        } else {
                            answer.header("ETag", "\"1\"")
                        };
                        (r.header_value("If-None-Match").map(str::to_string), answer)
                    },
                )
                .expect("served")
            })
        });
        let client = Client::new(&format!("http://{address}"), "eu-north-1", "AKID", None)
            .expect("endpoint")
            .timing_out_after(Duration::from_secs(2));
        let stored = client.put_new("orders", "a.edi", b"x").expect("stored");
        assert_eq!(stored.as_deref(), Some("\"1\""));
        let conditions = far_end.join().expect("thread");
        assert_eq!(conditions, [Some("*".to_string()), Some("*".to_string())]);
    }

    #[test]
    fn a_server_failure_is_worth_repeating_and_a_client_one_is_not() {
        assert!(judge(Response::new(503)).expect_err("server").retryable);
        assert!(judge(Response::new(429)).expect_err("throttled").retryable);
        let slow = Response::new(400).body(crate::xml::error("SlowDown", "").as_bytes());
        assert!(judge(slow).expect_err("slow down").retryable);
        assert!(!judge(Response::new(403)).expect_err("forbidden").retryable);
        assert!(Client::new("orders.local", "r", "a", None).is_err());
    }
}
