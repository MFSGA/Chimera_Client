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

    /// Evaluate this rule for routing. `None` means an IP lookup is required
    /// before the result can be decided; passing `allow_ip_resolution = false`
    /// evaluates with only the IP facts already present in the session.
    fn evaluate_for_route(
        &self,
        sess: &Session,
        allow_ip_resolution: bool,
    ) -> Option<bool> {
        if allow_ip_resolution && self.should_resolve_ip_for_session(sess) {
            None
        } else {
            Some(self.apply(sess))
        }
    }

    /// Evaluate this rule while allowing process rules to request attribution
    /// only when the matcher is reached. Matchers that do not use process
    /// metadata keep the normal routing behavior.
    fn evaluate_for_route_with_process(
        &self,
        sess: &mut Session,
        allow_ip_resolution: bool,
        _find_process: &mut dyn FnMut(&mut Session),
    ) -> Option<bool> {
        self.evaluate_for_route(sess, allow_ip_resolution)
    }

    /// Explicit egress-interface constraint carried by the selected rule.
    fn interface(&self) -> Option<&str> {
        None
    }
}
