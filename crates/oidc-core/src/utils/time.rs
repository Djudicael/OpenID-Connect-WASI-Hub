/// Time formatting utilities.
pub fn format_timestamp(seconds: u64) -> String {
    let ts = jiff::Timestamp::from_second(seconds as i64).unwrap_or(jiff::Timestamp::UNIX_EPOCH);
    ts.to_string()
}
