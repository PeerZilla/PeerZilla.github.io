//! Core value types. Browser `File` handles live in the browser adapter registry, not here.

use crate::error::CoreError;
use crate::invite::RandomSource;

macro_rules! opaque_id {
    ($name:ident) => {
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name([u8; 16]);

        impl $name {
            pub const fn from_bytes(b: [u8; 16]) -> Self {
                Self(b)
            }
            pub fn random(rng: &mut impl RandomSource) -> Result<Self, CoreError> {
                Ok(Self(rng.array()?))
            }
            pub const fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }
            /// Short non-secret route token for in-app hash routes.
            pub fn short(&self) -> String {
                self.0[..6].iter().map(|b| format!("{b:02x}")).collect()
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "{}({})", stringify!($name), self.short())
            }
        }
    };
}

opaque_id!(ShareId);
opaque_id!(RecipientId);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileMeta {
    pub id: u32,
    pub name: String,
    pub size: u64,
    pub mime_hint: String,
}

/// In-app views; route IDs are ephemeral and non-secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum View {
    Home,
    Send,
    NewShare,
    Share(u32),
    Receive,
    ManualConnection,
    Transfer(u32),
    Verified(u32),
    Help,
}

impl View {
    pub fn to_hash(&self) -> String {
        match self {
            View::Home => "#/".into(),
            View::Send => "#/send".into(),
            View::NewShare => "#/send/new".into(),
            View::Share(n) => format!("#/share/{n}"),
            View::Receive => "#/receive".into(),
            View::ManualConnection => "#/manual".into(),
            View::Transfer(n) => format!("#/transfer/{n}"),
            View::Verified(n) => format!("#/verified/{n}"),
            View::Help => "#/help".into(),
        }
    }

    /// Parses an in-app route. Anything else (including `#join=`) is not a view.
    pub fn from_hash(hash: &str) -> Option<View> {
        let path = hash.strip_prefix('#').unwrap_or(hash);
        let path = path.strip_prefix('/').unwrap_or(path);
        let mut it = path.splitn(2, '/');
        let head = it.next().unwrap_or("");
        let tail = it.next();
        let num = |t: Option<&str>| t.and_then(|s| s.parse::<u32>().ok());
        Some(match (head, tail) {
            ("", None) => View::Home,
            ("send", None) => View::Send,
            ("send", Some("new")) => View::NewShare,
            ("share", t) => View::Share(num(t)?),
            ("receive", None) => View::Receive,
            ("manual", None) => View::ManualConnection,
            ("transfer", t) => View::Transfer(num(t)?),
            ("verified", t) => View::Verified(num(t)?),
            ("help", None) => View::Help,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Progress {
    pub accepted_total: u64,
    pub confirmed: u64,
    pub rate: Option<f64>,
    pub eta: Option<f64>,
}

impl Progress {
    /// Byte progress in [0, 1]; zero total reports 0 until verified elsewhere.
    pub fn fraction(&self) -> f64 {
        if self.accepted_total == 0 {
            0.0
        } else {
            (self.confirmed as f64 / self.accepted_total as f64).clamp(0.0, 1.0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_roundtrip() {
        for v in [
            View::Home,
            View::Send,
            View::NewShare,
            View::Share(3),
            View::Receive,
            View::ManualConnection,
            View::Transfer(1),
            View::Verified(2),
            View::Help,
        ] {
            assert_eq!(View::from_hash(&v.to_hash()), Some(v));
        }
        assert_eq!(View::from_hash("#join=v1.a.b"), None);
        assert_eq!(View::from_hash("#/share/x"), None);
        assert_eq!(View::from_hash(""), Some(View::Home));
    }

    #[test]
    fn progress_clamped() {
        let p = Progress {
            accepted_total: 10,
            confirmed: 20,
            rate: None,
            eta: None,
        };
        assert_eq!(p.fraction(), 1.0);
        assert_eq!(Progress::default().fraction(), 0.0);
    }
}
