//! Conversions for DNSSEC timestamps (RFC 4034 section 3.2).

/// Formats seconds since the epoch as YYYYMMDDHHmmSS (UTC).
pub fn format_timestamp(ts: u32) -> String {
    let secs = ts as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}{m:02}{d:02}{:02}{:02}{:02}",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Parses either YYYYMMDDHHmmSS or a plain number of seconds.
pub fn parse_timestamp(s: &str) -> Option<u32> {
    if s.len() == 14 && s.bytes().all(|b| b.is_ascii_digit()) {
        let n = |a: usize, b: usize| s[a..b].parse::<i64>().ok();
        let (y, mo, d) = (n(0, 4)?, n(4, 6)?, n(6, 8)?);
        let (h, mi, se) = (n(8, 10)?, n(10, 12)?, n(12, 14)?);
        if !(1..=12).contains(&mo) || h > 23 || mi > 59 || se > 60 {
            return None;
        }
        let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
        let month_days = match mo {
            2 if leap => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        };
        if !(1..=month_days).contains(&d) {
            return None;
        }
        let secs = days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se;
        // Serial arithmetic: DNSSEC timestamps wrap modulo 2^32.
        Some(secs.rem_euclid(1 << 32) as u32)
    } else {
        s.parse().ok()
    }
}

/// True when `a` is at or before `b` in RFC 1982 serial-number arithmetic.
pub fn serial_le(a: u32, b: u32) -> bool {
    a == b || (b.wrapping_sub(a) as i32) > 0
}

// Howard Hinnant's civil calendar algorithms.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_round_trip() {
        assert_eq!(parse_timestamp("19700101000000"), Some(0));
        assert_eq!(parse_timestamp("20240101000000"), Some(1_704_067_200));
        assert_eq!(format_timestamp(1_704_067_200), "20240101000000");
        assert_eq!(parse_timestamp("12345"), Some(12345));
        assert_eq!(parse_timestamp("20241301000000"), None);
        assert_eq!(parse_timestamp("20240231000000"), None);
        assert_eq!(parse_timestamp("20230229000000"), None);
        assert!(parse_timestamp("20240229000000").is_some());
    }

    #[test]
    fn serial_comparison_wraps() {
        assert!(serial_le(1, 2));
        assert!(!serial_le(2, 1));
        assert!(serial_le(u32::MAX, 5));
    }
}
