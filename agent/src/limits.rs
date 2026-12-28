//! Limits that a site or route can set in the deployment file.
use serde::{Deserialize, Serialize};

const KIB: u32 = 1024;
const MIB: u32 = 1024 * KIB;

/// A request body size such as `512KiB` or `5MiB`.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(try_from = "String", into = "String")]
pub struct Size(u32);

impl Size {
    /// ModSecurity holds a whole body in memory and one worker inspects it at a time.
    const MAX: u32 = 16 * MIB;

    pub fn bytes(self) -> u32 {
        self.0
    }
}

impl Default for Size {
    fn default() -> Self {
        Self(MIB)
    }
}

impl TryFrom<String> for Size {
    type Error = &'static str;
    fn try_from(raw: String) -> Result<Self, Self::Error> {
        let parse = |suffix: &str, unit: u32| {
            let digits = raw.strip_suffix(suffix)?;
            let canonical = !digits.starts_with(['0', '+']);
            digits
                .parse::<u32>()
                .ok()
                .filter(|_| canonical)?
                .checked_mul(unit)
        };
        parse("KiB", KIB)
            .or_else(|| parse("MiB", MIB))
            .filter(|&bytes| bytes <= Self::MAX)
            .map(Self)
            .ok_or("Use a body limit from 1KiB to 16MiB, such as 512KiB or 5MiB")
    }
}

impl From<Size> for String {
    fn from(size: Size) -> Self {
        match size.0 {
            bytes if bytes % MIB == 0 => format!("{}MiB", bytes / MIB),
            bytes => format!("{}KiB", bytes / KIB),
        }
    }
}

/// Limits per client that apply before inspection, on top of the route quotas.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct ClientLimits {
    pub requests_per_second: u32,
    pub burst: u32,
    pub connections: u32,
}

impl Default for ClientLimits {
    fn default() -> Self {
        Self {
            requests_per_second: 40,
            burst: 80,
            connections: 80,
        }
    }
}

impl ClientLimits {
    pub fn valid(&self) -> bool {
        [self.requests_per_second, self.burst, self.connections]
            .iter()
            .all(|n| (1..=10000).contains(n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_sizes() {
        for (raw, bytes) in [("1KiB", 1024), ("1536KiB", 1572864), ("5MiB", 5242880)] {
            let size = Size::try_from(raw.to_string()).unwrap();
            assert_eq!((size.bytes(), String::from(size).as_str()), (bytes, raw));
        }
        assert_eq!(String::from(Size::default()), "1MiB");
        for raw in [
            "",
            "0KiB",
            "0MiB",
            "+1MiB",
            "01MiB",
            "17MiB",
            "16385KiB",
            "4294967295MiB",
            "5",
            "5MB",
            "5m",
            "5 MiB",
            "-1MiB",
            "1.5MiB",
            "MiB",
            "5MiB;",
        ] {
            assert!(Size::try_from(raw.to_string()).is_err(), "{raw}");
        }
    }
}
