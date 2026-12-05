//! Typed core errors. Messages carry no secrets, paths or file content.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreError {
    InvalidCode,
    Random,
    AliasUnavailable,
    ClockUncertain,
    Overflow,
}

impl core::fmt::Display for CoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            CoreError::InvalidCode => "invalid code",
            CoreError::Random => "secure randomness unavailable",
            CoreError::AliasUnavailable => "routing alias unavailable",
            CoreError::ClockUncertain => "clock uncertain",
            CoreError::Overflow => "counter overflow",
        })
    }
}

impl std::error::Error for CoreError {}
