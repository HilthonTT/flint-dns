//! Built-in trust anchors for the root zone (IANA root-anchors.xml).

use data_encoding::HEXUPPER;

use crate::rdata::Ds;

/// KSK-2017 (key tag 20326) and KSK-2024 (key tag 38696).
const ROOT_ANCHORS: &[(u16, u8, u8, &str)] = &[
    (
        20326,
        8,
        2,
        "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
    ),
    (
        38696,
        8,
        2,
        "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
    ),
];

pub fn root_anchors() -> Vec<Ds> {
    ROOT_ANCHORS
        .iter()
        .map(|&(key_tag, algorithm, digest_type, hex)| Ds {
            key_tag,
            algorithm,
            digest_type,
            digest: HEXUPPER
                .decode(hex.as_bytes())
                .expect("valid anchor digest"),
        })
        .collect()
}
