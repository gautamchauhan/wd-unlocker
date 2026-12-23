pub mod detect;
pub mod ipc;
pub mod protocol;
pub mod sg;
pub mod text;

/// Format a 512-byte sector count (from Linux `/sys/block/*/size`) as a human-readable size.
pub fn format_size(size_sectors: u64) -> String {
    if size_sectors == 0 {
        return String::new();
    }
    let gb = (size_sectors as f64) * 512.0 / 1e9;
    if gb >= 1000.0 {
        format!("{:.2} TB", gb / 1000.0)
    } else {
        format!("{:.0} GB", gb)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_size_edge_cases() {
        assert_eq!(format_size(0), "");
        assert_eq!(format_size(976_773_168), "500 GB");
        assert_eq!(format_size(1_953_525_168), "1.00 TB");
        assert_eq!(format_size(3_907_029_168), "2.00 TB");
    }
}
