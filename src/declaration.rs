//! This technology's declaration: the transport guide's "The declaration",
//! `module/core/capability/transport/doc/adding-a-transport.md`.
//! `access_key_id` is the AWS crate's, taken by that crate's own
//! `declaration` feature.

use xcore::settings::{Applies, Kind, Presence, Setting, Settings};

/// Every setting a Location takes beyond its address, the S3 endpoint,
/// `https://s3.<region>.amazonaws.com`. The access key ID is
/// `access_key_id`; its secret access key is the Location's `secret`, never
/// a setting. A Send Location's `name` is the capability's pattern
/// (`transport::file_name::PATTERN`).
pub const SETTINGS: &Settings = &Settings {
    technology: env!("CARGO_PKG_NAME"),
    settings: &[
        Setting {
            name: "region",
            kind: Kind::Text,
            presence: Presence::Required,
            meaning: "The AWS region requests are signed for, eu-north-1.",
            applies: Applies::Both,
        },
        aws::access_key::ACCESS_KEY_ID,
        Setting {
            name: "bucket",
            kind: Kind::Text,
            presence: Presence::Required,
            meaning: "The bucket objects are taken from, and put in when a send target \
                      names none.",
            applies: Applies::Both,
        },
        Setting {
            name: "prefix",
            kind: Kind::Text,
            presence: Presence::Optional,
            meaning: "The key prefix a Receive Location takes objects under and a Send \
                      Location puts each under, in/; the whole bucket when left out.",
            applies: Applies::Both,
        },
        transport::file_name::PATTERN,
        transport::configured::timeout(
            Applies::Both,
            None,
            "How long an endpoint that stops answering is waited on; unbounded \
             when left out.",
        ),
    ],
};

/// This technology's schemes, as [`transport::Configured::SCHEMES`] defines
/// them.
pub const SCHEMES: &[&str] = &["aws-s3"];
