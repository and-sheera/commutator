/// `v1.2.3` or `1.2.3.4`: up to four numbers. Anything else, a preview tag among them, is not a
/// version an update may offer.
fn parse(version: &str) -> Option<Vec<u64>> {
    let parts: Vec<_> = version
        .strip_prefix('v')
        .unwrap_or(version)
        .split('.')
        .collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    parts
        .into_iter()
        .map(|part| {
            (!part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
                .then(|| part.parse().ok())
                .flatten()
        })
        .collect()
}

/// Numeric per component: 1.0.10 is newer than 1.0.9. A missing component is zero, so the
/// Windows file version 2.2.0.0 equals the release tag v2.2.0.
pub fn is_newer(candidate: &str, installed: &str) -> bool {
    let (Some(candidate), Some(installed)) = (parse(candidate), parse(installed)) else {
        return false;
    };
    let width = candidate.len().max(installed.len());
    let padded = |parts: &[u64]| {
        (0..width)
            .map(|i| parts.get(i).copied().unwrap_or(0))
            .collect::<Vec<_>>()
    };
    padded(&candidate) > padded(&installed)
}
