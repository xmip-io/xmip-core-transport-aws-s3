# xmip-core-transport-aws-s3

Amazon S3 (Simple Storage Service) transport, over its REST API signed by Signature Version 4, which every object store since speaks too: one object is one Stream, its key kept beside it. A Receive Location lists a prefix, gets each object as the runtime first reads it, and deletes it once the runtime accepts it; a Send Location puts each Message as an object under its prefix. A bucket and a prefix are a Location. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

What AWS (Amazon Web Services) speaks over HTTP, what Signature Version 4 asks of a request among it, comes from [xmip-core-transport-aws](https://github.com/xmip-io/xmip-core-transport-aws) (ADR-0044, amendment 2026-09-24); the endpoint, HTTP itself and the judgment of an answer from [xmip-core-transport-http](https://github.com/xmip-io/xmip-core-transport-http). Requests go on connections kept between them (`http::endpoint::Connections`, offering HTTP/1.1). The origin URI is `aws-s3://bucket/key` (`origin`).

## One node receives an object

Several nodes may list one bucket; each object is received by one of them (ADR-0024, amendment 2026-11-20). A receive claims each object it hands over by putting `<key>.xmip-claim` beside it with `If-None-Match: *` (`Client::put_new`), which S3 stores only where no object of that key exists and answers `412 Precondition Failed` otherwise: "the first write operation to finish succeeds" ([*conditional writes*](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html)). The claim holds the claimed name the file family records, the key, the node's location, which start of it claimed and the time in nanoseconds; an object whose claim is listed is passed over without a request, and one whose put S3 refuses is passed over. The sequence is the capability's, written once (`transport::listed::Claims`); this crate implements only the bucket's calls (`bucket::Bucket`, `transport::listed::Store`).

The claim is deleted with `If-Match` its own `ETag` however the cycle ends, after the object on Accepted and alone on Refused and Failed; one S3 does not answer is deleted at the next listing. A node that starts again (`Configured::on_node`) reads each claim listed at its first receive that reaches S3 and deletes every one an earlier start of the node holds, never one of its own start, whichever of its Locations made it (ADR-0024, amendment 2026-11-22); another node's claim is left whatever its age, so a node gone for good leaves its objects claimed and in place. Per object the claim costs one conditional `PUT` at the listing and one `DELETE` at its verdict, and the Location's access key needs `s3:PutObject` for it. `Transport::claims` answers the same claim for one object by its address. An S3-compatible endpoint that ignores `If-None-Match: *` lets every claim's put succeed, so two nodes may both receive an object from it: twice, never lost (open problem 75).

## Acknowledgement

A receive deletes nothing and gets nothing: it lists the prefix, and each object's `GET` is made when the runtime first reads its body (`transport::listed::Claims::listed`, the capability's one object-store receive, over `transport::body::fetched`), whole (`net::http` reads a response body whole), so a receive that lists a hundred objects holds none of them in memory. Every object stays in the bucket until the runtime gives its verdict after the whole receive cycle (runtime-model section 5):

- **Accepted** deletes the object.
- **Refused** leaves it where it lies: a refusal is not a consumption, and a Stream refused at a transport gate was never written to the Ledger, so the object is the only copy. This Location does not receive it again while its `ETag` is unchanged (`transport::Refused`, which the listing is sifted through; the client lists each key with its `ETag`, read by the capability's one listing scan, `transport::listed::Listing`); one written again under its key has another `ETag` and is a new arrival. The memory is the node process's: a node started again receives a refused object once more, refuses it once more, and remembers it from then on.
- **Failed** leaves it, and the next receive lists and gets it again.

A crash before the verdict leaves the object too, claimed until its node starts again: at least once, never a loss.

The get and the delete hold to the `ETag` the listing gave, in `If-Match` (`Client::get_as_listed`, `Client::delete_as_listed`; ADR-0024, amendment 2026-11-19), for no extra request. An object written again between its listing and its first read is not read under the old `ETag`: S3 answers `412`, the read fails, the cycle fails, nothing is deleted, and the next listing takes what lies there now as a new arrival. An object written again between its read and its acceptance is not deleted: S3 answers `412`, and what was accepted is done with while the replacement stays for the next listing. S3 answers `404` where the object was deleted since and, for a delete, `409` where a `PUT` or `DELETE` completed while it was being judged; each is the same "changed", read from the status before the answer is judged. General purpose buckets take `If-Match` on `DELETE` since 2025-09-16, and it asks for `s3:GetObject` beside `s3:DeleteObject`. Sources: AWS, [*GetObject*](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html), [*DeleteObject*](https://docs.aws.amazon.com/AmazonS3/latest/API/API_DeleteObject.html), [*How to perform conditional deletes*](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-deletes.html), [*Amazon S3 now supports conditional deletes in S3 general purpose buckets*](https://aws.amazon.com/about-aws/whats-new/2025/09/amazon-s3-conditional-deletes-s3-general-purpose-buckets).

`Client::put_new` is a receive's claim and the archive's put: `PUT` with `If-None-Match: *`, which S3 answers `412` where an object is there already, writing nothing over it, and otherwise the `ETag` it stored, which it hands back; a `409 ConditionalRequestConflict` is retried once, as AWS says ([*PutObject*](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html)). A Send Location's put, `Client::put`, writes over what is there, as S3 does.

## What a send writes

A Send Location's address is the endpoint alone, and every send names the empty target (`Configured::own_target` is `transport::destination::OWN`): the bucket its `bucket` setting names. Each Message is put there as one object, its key the Location's `prefix` and the name the file family names a file by, written once in the transport capability (`transport::file_name::Naming::placed`; ADR-0024, amendment 2026-12-02): the name the Message was received under, `file.name` in its context; where it carries none, the Send Location's `name` pattern, `{message}` in it the Message's identifier; or the identifier alone. A name naming a path (`..`, `sub/order.edi`) is refused in words, permanently, and nothing is put; the key is percent-encoded on the wire as every key is (`codec::percent`). An object already under the key is written over, as S3 does: two Messages received under one name leave the last one's object. A test or a tool that sends bytes it holds names the key itself, a key alone (its folder kept, `in/order.edi`) or `aws-s3://bucket/key`; a name without a folder is put under the prefix.

The `PUT` sends the Message as it is read from Xmip Storage, never gathered (`Transport::sending` says `Streamed`): Signature Version 4 signs the payload's SHA-256 before the request goes, so the Message is read twice from its start, once to hash it (`aws::signing::payload_hash`) and once as its body is written a piece at a time on the http technology's kept connection (`Client::put`, `endpoint::Connections::exchange_from`), rather than held between the two, the request signed for that hash (`aws::signing::Signer::sign_hashed`) and `x-amz-content-sha256` carrying it. A Stream is immutable, so both reads give the same bytes. The runtime's byte budget for sends charges it six chunks, not the Message (open problem 38; ADR-0018, amendment 2026-12-02). `tests/bounded.rs` puts 16 MiB to a far end that digests it as it comes, the Message opened twice and the process holding under a mebibyte meanwhile.

```toml
[[send_locations]]
name = "Billing"
address = "aws-s3://https://s3.eu-north-1.amazonaws.com"
[send_locations.settings]
region = "eu-north-1"
bucket = "billing"
prefix = "out/"                  # out/order-1001.edi, for order-1001.edi dropped in
name = "order-{message}.edi"     # out/order-<identifier>.edi, for one received otherwise
```

## Security

- **The wire.** Xmip's TLS (Transport Layer Security), [xmip-core-library-tls](https://github.com/xmip-io/xmip-core-library-tls), carries every listing, get, claim, delete and put to an `https://` endpoint, by the http technology's `tls` feature. An `http://` endpoint, a stand-in's or an S3-compatible store's, is in the clear.
- **What it presents.** A put, a listing, a claim, a get and a delete each carry a Signature Version 4 signature in `Authorization` (`Configured::FRAMES`, `aws::signing::FRAMES`), under the `s3` scope (`client::SERVICE`) and the Location's `region`, made by [xmip-core-authenticate-aws-sigv4](https://github.com/xmip-io/xmip-core-authenticate-aws-sigv4). The signer is built `hashing_payload_in_header` (`aws::signing::Signer`), so the payload hash travels in `x-amz-content-sha256` as S3 asks. Whose secret signs, and when, is [the AWS crate's](https://github.com/xmip-io/xmip-core-transport-aws#signing) to say.
- **The far end** (`Session`, `S3Transport::admitting`) answers a request its admission refuses `403 SignatureDoesNotMatch`, and takes every request where it is handed none, as an open bucket does.
- **Not spoken yet.** Nothing the service's protocol defines (open problem 278).

## The declaration

`src/declaration.rs` declares the settings and the scheme, `aws-s3`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration). `access_key_id` comes from the AWS crate's own `declaration` feature, and `name` is the capability's pattern (`transport::file_name::PATTERN`).

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `region` | both | required | the AWS region requests are signed for |
| `access_key_id` | both | optional | the access key ID requests are signed as |
| `bucket` | both | required | the bucket objects are taken from and put in |
| `prefix` | both | optional | the key prefix received under and put under; the whole bucket when left out |
| `name` | send | optional | the pattern an object is named by where the Message carries no name |
| `timeout` | both | optional | how long an endpoint that stops answering is waited on |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
