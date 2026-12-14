//! Access tiers, expressed as OAuth scopes.

use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// An access tier granted by an OAuth scope.
///
/// The variants are ordered from least to most privileged. A token holding a
/// broader scope also satisfies requirements for narrower ones, so
/// [`Scope::Root`] grants everything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema)]
pub enum Scope {
    /// Read-only access to sessions, files, logs, and events.
    Read,
    /// Send input to agents, start jobs, git writes, project tasks.
    Operate,
    /// Write outside project roots, manage config and watches.
    Admin,
    /// Execute as root through `belay-root`, always with out-of-band approval.
    Root,
}

impl Scope {
    /// The wire name of the scope, e.g. `belay.read`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Scope::Read => "belay.read",
            Scope::Operate => "belay.operate",
            Scope::Admin => "belay.admin",
            Scope::Root => "belay.root",
        }
    }

    /// All scopes, narrowest first.
    pub const ALL: [Scope; 4] = [Scope::Read, Scope::Operate, Scope::Admin, Scope::Root];

    /// Whether holding `self` satisfies a requirement for `required`.
    ///
    /// Broader scopes imply narrower ones: `belay.operate` satisfies a
    /// `belay.read` check, and `belay.root` satisfies everything.
    pub fn grants(self, required: Scope) -> bool {
        self >= required
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Scope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Scope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        match value.as_str() {
            "belay.read" | "read" => Ok(Scope::Read),
            "belay.operate" | "operate" => Ok(Scope::Operate),
            "belay.admin" | "admin" => Ok(Scope::Admin),
            "belay.root" | "root" => Ok(Scope::Root),
            other => Err(serde::de::Error::custom(format!("unknown scope: {other}"))),
        }
    }
}

impl FromStr for Scope {
    type Err = UnknownScope;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Scope::ALL
            .into_iter()
            .find(|scope| scope.as_str() == value)
            .ok_or_else(|| UnknownScope(value.to_owned()))
    }
}

/// Returned when a scope string is not one of the four Belay scopes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown scope: {0}")]
pub struct UnknownScope(pub String);

/// A set of granted scopes with hierarchy-aware checks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeSet {
    scopes: Vec<Scope>,
}

impl ScopeSet {
    /// Build a set from scopes, dropping duplicates.
    pub fn new(scopes: impl IntoIterator<Item = Scope>) -> Self {
        let mut set: Vec<Scope> = scopes.into_iter().collect();
        set.sort();
        set.dedup();
        Self { scopes: set }
    }

    /// Parse a space-delimited scope string as used by OAuth.
    pub fn parse(value: &str) -> Result<Self, UnknownScope> {
        value
            .split_ascii_whitespace()
            .map(Scope::from_str)
            .collect::<Result<Vec<_>, _>>()
            .map(Self::new)
    }

    /// Whether the set satisfies `required`, directly or through a broader scope.
    pub fn contains(&self, required: Scope) -> bool {
        self.scopes.iter().any(|held| held.grants(required))
    }

    /// The scopes in the set, narrowest first.
    pub fn iter(&self) -> impl Iterator<Item = Scope> + '_ {
        self.scopes.iter().copied()
    }

    /// Whether no scope is granted.
    pub fn is_empty(&self) -> bool {
        self.scopes.is_empty()
    }
}

impl fmt::Display for ScopeSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let joined = self
            .scopes
            .iter()
            .map(|scope| scope.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        f.write_str(&joined)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_names_round_trip() {
        for scope in Scope::ALL {
            assert_eq!(scope.as_str().parse::<Scope>(), Ok(scope));
        }
    }

    #[test]
    fn broader_scope_grants_narrower() {
        assert!(Scope::Root.grants(Scope::Read));
        assert!(Scope::Operate.grants(Scope::Read));
        assert!(!Scope::Read.grants(Scope::Operate));
        assert!(!Scope::Admin.grants(Scope::Root));
    }

    #[test]
    fn set_parsing_and_membership() {
        let set = ScopeSet::parse("belay.operate belay.read belay.operate").unwrap();
        assert!(set.contains(Scope::Read));
        assert!(set.contains(Scope::Operate));
        assert!(!set.contains(Scope::Root));
        assert_eq!(set.to_string(), "belay.read belay.operate");
    }

    #[test]
    fn unknown_scope_is_rejected() {
        assert!(ScopeSet::parse("belay.read bogus").is_err());
        assert!(ScopeSet::parse("").unwrap().is_empty());
    }

    #[test]
    fn serde_accepts_config_and_short_forms() {
        let scope: Scope = serde_json::from_str("\"belay.read\"").unwrap();
        assert_eq!(scope, Scope::Read);
        let short: Scope = serde_json::from_str("\"operate\"").unwrap();
        assert_eq!(short, Scope::Operate);
        assert_eq!(
            serde_json::to_string(&Scope::Root).unwrap(),
            "\"belay.root\""
        );
    }
}
