//! The little XML S3 speaks: a listing naming keys with their `ETag`s, an
//! error naming a code.
//!
//! Written by hand, both documents flat; read back by the
//! estate's flat scan (`codec::xml`), which is a scan, not a tree, because the one
//! question either side asks is the text of an element by its name.

use codec::xml::escape;
use transport::listed::Listing;

/// How a `ListBucketResult` names an object: each `<Contents>`' key with
/// its `ETag`, the stamp that changes whenever it is written again; read
/// by the capability's one listing scan.
pub const OBJECTS: Listing = Listing {
    entry: "Contents",
    name: "Key",
    stamp: "ETag",
    modified: "LastModified",
    folder: None,
    next: "NextContinuationToken",
};

/// When every object the service's side here holds was written, as S3 writes
/// a moment: it keeps no time of its own.
pub const WRITTEN: &str = "2026-10-04T08:00:00.000Z";

/// A `ListBucketResult` naming `objects` — each a key with its `ETag` —
/// under `prefix` in `bucket`, written into one `String` as it goes, and
/// where there are more, `next`, the token they are asked by.
#[must_use]
pub fn listing(
    bucket: &str,
    prefix: &str,
    objects: &[(String, String)],
    next: Option<&str>,
) -> String {
    let mut listing = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
         <Name>{}</Name><Prefix>{}</Prefix><KeyCount>{}</KeyCount>\
         <MaxKeys>1000</MaxKeys><IsTruncated>{}</IsTruncated>",
        escape(bucket),
        escape(prefix),
        objects.len(),
        next.is_some()
    );
    if let Some(next) = next {
        listing.push_str("<NextContinuationToken>");
        listing.push_str(&escape(next));
        listing.push_str("</NextContinuationToken>");
    }
    for (key, tag) in objects {
        listing.push_str("<Contents><Key>");
        listing.push_str(&escape(key));
        listing.push_str("</Key><ETag>");
        listing.push_str(&escape(tag));
        listing.push_str("</ETag><LastModified>");
        listing.push_str(WRITTEN);
        listing.push_str("</LastModified></Contents>");
    }
    listing.push_str("</ListBucketResult>");
    listing
}

/// An `Error` naming `code`.
#[must_use]
pub fn error(code: &str, message: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <Error><Code>{}</Code><Message>{}</Message></Error>",
        escape(code),
        escape(message)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use codec::xml::{text, texts};

    #[test]
    fn a_listing_names_its_keys_and_etags_back_with_entities_intact() {
        let held = vec![
            ("in/a&b.edi".to_string(), "\"1\"".to_string()),
            ("in/<c>.edi".to_string(), "\"2\"".to_string()),
        ];
        let xml = listing("orders", "in/", &held, Some("in/<c>.edi"));
        assert!(xml.contains("<Key>in/a&amp;b.edi</Key><ETag>&quot;1&quot;</ETag>"));
        let (objects, next) = OBJECTS.page(&xml).expect("read");
        let held: Vec<_> = (held.into_iter())
            .map(|(name, stamp)| transport::listed::Entry::new(name, stamp, Some(WRITTEN)))
            .collect();
        assert_eq!(objects, held);
        assert_eq!(next.as_deref(), Some("in/<c>.edi"));
        assert_eq!(text(&xml, "Prefix").expect("read").as_deref(), Some("in/"));
        assert_eq!(texts(&xml, "Absent").expect("read"), [] as [String; 0]);
        OBJECTS
            .objects("<Contents><Key>unclosed")
            .expect_err("a listing cut short is not all there is");
        let untagged = OBJECTS
            .objects("<Contents><Key>k</Key></Contents>")
            .expect_err("no ETag");
        assert!(untagged.message.contains("ETag"), "{untagged}");
    }

    #[test]
    fn an_error_names_its_code() {
        let xml = error(
            "SignatureDoesNotMatch",
            "The request signature we calculated",
        );
        assert_eq!(
            text(&xml, "Code").expect("read").as_deref(),
            Some("SignatureDoesNotMatch")
        );
        assert_eq!(text(&xml, "Absent").expect("read"), None);
    }
}
