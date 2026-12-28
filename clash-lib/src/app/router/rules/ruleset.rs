use crate::{
    app::{
        remote_content_manager::providers::rule_provider::ThreadSafeRuleProvider,
        router::rules::RuleMatcher,
    },
    session::Session,
};

#[derive(Clone)]
pub struct RuleSet {
    pub rule_set: String,
    pub target: String,
    pub rule_provider: ThreadSafeRuleProvider,
    pub no_resolve: bool,
}

impl RuleSet {
    pub fn new(
        rule_set: String,
        target: String,
        rule_provider: ThreadSafeRuleProvider,
        no_resolve: bool,
    ) -> Self {
        Self {
            rule_set,
            target,
            rule_provider,
            no_resolve,
        }
    }
}

impl std::fmt::Display for RuleSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.no_resolve {
            write!(f, "{} rule-set {} no-resolve", self.target, self.rule_set)
        } else {
            write!(f, "{} rule-set {}", self.target, self.rule_set)
        }
    }
}

impl RuleMatcher for RuleSet {
    fn apply(&self, sess: &Session) -> bool {
        self.rule_provider.search(sess)
    }

    fn target(&self) -> &str {
        self.target.as_str()
    }

    fn payload(&self) -> String {
        self.rule_set.clone()
    }

    fn type_name(&self) -> &str {
        "RuleSet"
    }

    fn should_resolve_ip(&self) -> bool {
        !self.no_resolve && self.rule_provider.should_resolve_ip()
    }

    fn should_resolve_ip_for_session(&self, sess: &Session) -> bool {
        !self.no_resolve && self.rule_provider.should_resolve_ip_for_session(sess)
    }

    fn evaluate_for_route(
        &self,
        sess: &Session,
        allow_ip_resolution: bool,
    ) -> Option<bool> {
        self.rule_provider
            .evaluate_for_session(sess, allow_ip_resolution && !self.no_resolve)
    }

    fn evaluate_for_route_with_process(
        &self,
        sess: &mut Session,
        allow_ip_resolution: bool,
        find_process: &mut dyn FnMut(&mut Session),
    ) -> Option<bool> {
        self.rule_provider.evaluate_for_session_with_process(
            sess,
            allow_ip_resolution && !self.no_resolve,
            find_process,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::remote_content_manager::providers::Provider;
    use crate::app::remote_content_manager::providers::rule_provider::{
        RuleProviderImpl, RuleSetBehavior, RuleSetFormat,
    };

    #[tokio::test]
    async fn no_resolve_rule_set_does_not_request_dns() {
        let provider = RuleProviderImpl::new(
            "ipcidr".to_string(),
            RuleSetBehavior::Ipcidr,
            RuleSetFormat::Text,
            None,
            None,
            None,
            None,
            Some(vec!["192.0.2.0/24".to_string()]),
        );
        provider.initialize().await.unwrap();
        let provider: ThreadSafeRuleProvider = std::sync::Arc::new(provider);
        let rule =
            RuleSet::new("ipcidr".to_string(), "PROXY".to_string(), provider, true);
        let session = Session {
            destination: crate::session::SocksAddr::Domain(
                "example.test".to_string(),
                443,
            ),
            ..Default::default()
        };

        assert!(!rule.should_resolve_ip());
        assert!(!rule.should_resolve_ip_for_session(&session));
    }

    #[tokio::test]
    async fn classical_process_rule_set_uses_lazy_attribution() {
        let provider = RuleProviderImpl::new(
            "processes".to_string(),
            RuleSetBehavior::Classical,
            RuleSetFormat::Text,
            None,
            None,
            None,
            None,
            Some(vec![
                "DOMAIN,example.com".to_string(),
                "PROCESS-NAME,browser".to_string(),
            ]),
        );
        provider.initialize().await.unwrap();
        let provider: ThreadSafeRuleProvider = std::sync::Arc::new(provider);
        let rule = RuleSet::new(
            "processes".to_string(),
            "PROXY".to_string(),
            provider,
            false,
        );

        let mut session = Session {
            destination: crate::session::SocksAddr::Domain(
                "example.com".to_string(),
                443,
            ),
            ..Default::default()
        };
        let lookups = std::sync::atomic::AtomicUsize::new(0);
        let mut find_process = |_sess: &mut Session| {
            lookups.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        };

        assert_eq!(
            rule.evaluate_for_route_with_process(
                &mut session,
                false,
                &mut find_process,
            ),
            Some(true)
        );
        assert_eq!(lookups.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}
