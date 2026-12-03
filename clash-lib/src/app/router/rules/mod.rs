use std::fmt::Display;

use crate::Session;

pub mod composite;
pub mod domain;
pub mod domain_keyword;
pub mod domain_regex;
pub mod domain_suffix;
pub mod geodata;
pub mod geoip;
pub mod ipcidr;
pub mod network;
pub mod port;
pub mod process;
pub mod ruleset;

pub mod final_;

pub trait RuleMatcher: Send + Sync + Unpin + Display {
    /// the Proxy to use
    fn target(&self) -> &str;

    /// the actual content of the rule
    fn payload(&self) -> String;

    /// check if the rule should apply to the session
    fn apply(&self, sess: &Session) -> bool;

    /// the type of the rule
    fn type_name(&self) -> &str;

    fn should_resolve_ip(&self) -> bool {
        false
    }

    /// Whether matching this rule against the current session needs a DNS
    /// lookup. Composite matchers override this to preserve short-circuiting.
    fn should_resolve_ip_for_session(&self, sess: &Session) -> bool {
        self.should_resolve_ip()
            && sess.destination.is_domain()
            && sess.resolved_ip.is_none()
    }

    /// Explicit egress-interface constraint carried by the selected rule.
    fn interface(&self) -> Option<&str> {
        None
    }
}
