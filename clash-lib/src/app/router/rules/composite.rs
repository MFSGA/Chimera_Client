use std::{collections::HashMap, fmt::Display};

use crate::{
    app::{
        remote_content_manager::providers::rule_provider::ThreadSafeRuleProvider,
        router::{RuleMatcher, map_rule_type},
    },
    common::{geodata::GeoDataLookup, mmdb::MmdbLookup},
    config::internal::rule::RuleType,
    session::Session,
};

enum RuleExpression {
    Rule(Box<dyn RuleMatcher>),
    And(Vec<RuleExpression>),
    Or(Vec<RuleExpression>),
    Not(Box<RuleExpression>),
}

impl RuleExpression {
    fn should_resolve_ip(&self) -> bool {
        match self {
            Self::Rule(rule) => rule.should_resolve_ip(),
            Self::And(expressions) | Self::Or(expressions) => {
                expressions.iter().any(Self::should_resolve_ip)
            }
            Self::Not(expression) => expression.should_resolve_ip(),
        }
    }

    fn should_resolve_ip_for_session(&self, session: &Session) -> bool {
        match self {
            Self::Rule(rule) => rule.should_resolve_ip_for_session(session),
            Self::And(expressions) => {
                for expression in expressions {
                    if expression.should_resolve_ip_for_session(session) {
                        return true;
                    }
                    if !expression.evaluate(session) {
                        return false;
                    }
                }
                false
            }
            Self::Or(expressions) => {
                for expression in expressions {
                    if expression.should_resolve_ip_for_session(session) {
                        return true;
                    }
                    if expression.evaluate(session) {
                        return false;
                    }
                }
                false
            }
            Self::Not(expression) => {
                expression.should_resolve_ip_for_session(session)
            }
        }
    }

    fn evaluate(&self, session: &Session) -> bool {
        match self {
            Self::Rule(rule) => rule.apply(session),
            Self::And(expressions) => {
                expressions.iter().all(|expr| expr.evaluate(session))
            }
            Self::Or(expressions) => {
                expressions.iter().any(|expr| expr.evaluate(session))
            }
            Self::Not(expression) => !expression.evaluate(session),
        }
    }

    fn evaluate_for_route(
        &self,
        session: &Session,
        allow_ip_resolution: bool,
    ) -> Option<bool> {
        match self {
            Self::Rule(rule) => {
                rule.evaluate_for_route(session, allow_ip_resolution)
            }
            Self::And(expressions) => {
                for expression in expressions {
                    if !expression
                        .evaluate_for_route(session, allow_ip_resolution)?
                    {
                        return Some(false);
                    }
                }
                Some(true)
            }
            Self::Or(expressions) => {
                for expression in expressions {
                    if expression.evaluate_for_route(session, allow_ip_resolution)? {
                        return Some(true);
                    }
                }
                Some(false)
            }
            Self::Not(expression) => expression
                .evaluate_for_route(session, allow_ip_resolution)
                .map(|matched| !matched),
        }
    }

    fn evaluate_for_route_with_process(
        &self,
        session: &mut Session,
        allow_ip_resolution: bool,
        find_process: &mut dyn FnMut(&mut Session),
    ) -> Option<bool> {
        match self {
            Self::Rule(rule) => rule.evaluate_for_route_with_process(
                session,
                allow_ip_resolution,
                find_process,
            ),
            Self::And(expressions) => {
                for expression in expressions {
                    if !expression.evaluate_for_route_with_process(
                        session,
                        allow_ip_resolution,
                        find_process,
                    )? {
                        return Some(false);
                    }
                }
                Some(true)
            }
            Self::Or(expressions) => {
                for expression in expressions {
                    if expression.evaluate_for_route_with_process(
                        session,
                        allow_ip_resolution,
                        find_process,
                    )? {
                        return Some(true);
                    }
                }
                Some(false)
            }
            Self::Not(expression) => expression
                .evaluate_for_route_with_process(
                    session,
                    allow_ip_resolution,
                    find_process,
                )
                .map(|matched| !matched),
        }
    }
}

pub struct CompositeRule {
    operator: String,
    expression: RuleExpression,
    target: String,
    raw_expression: String,
}

impl CompositeRule {
    pub fn new(
        operator: &str,
        expression: &str,
        target: &str,
        mmdb: Option<MmdbLookup>,
        geodata: Option<GeoDataLookup>,
        providers: Option<&HashMap<String, ThreadSafeRuleProvider>>,
    ) -> Result<Self, crate::Error> {
        let parsed =
            Self::parse_expression(operator, expression, mmdb, geodata, providers)?;
        Ok(Self {
            operator: operator.to_string(),
            expression: parsed,
            target: target.to_string(),
            raw_expression: expression.to_string(),
        })
    }

    fn parse_expression(
        operator: &str,
        expression: &str,
        mmdb: Option<MmdbLookup>,
        geodata: Option<GeoDataLookup>,
        providers: Option<&HashMap<String, ThreadSafeRuleProvider>>,
    ) -> Result<RuleExpression, crate::Error> {
        let expression = expression.trim();
        if !expression.starts_with('(') || !expression.ends_with(')') {
            return Err(crate::Error::InvalidConfig(format!(
                "composite expression must be wrapped in parentheses: {expression}"
            )));
        }
        let children = Self::parse_children(
            &expression[1..expression.len() - 1],
            mmdb,
            geodata,
            providers,
        )?;
        match operator {
            "AND" => Ok(RuleExpression::And(children)),
            "OR" => Ok(RuleExpression::Or(children)),
            "NOT" if children.len() == 1 => Ok(RuleExpression::Not(Box::new(
                children.into_iter().next().unwrap(),
            ))),
            "NOT" => Err(crate::Error::InvalidConfig(
                "NOT operator requires exactly one sub-expression".to_string(),
            )),
            _ => Err(crate::Error::InvalidConfig(format!(
                "unknown composite operator: {operator}"
            ))),
        }
    }

    fn parse_children(
        input: &str,
        mmdb: Option<MmdbLookup>,
        geodata: Option<GeoDataLookup>,
        providers: Option<&HashMap<String, ThreadSafeRuleProvider>>,
    ) -> Result<Vec<RuleExpression>, crate::Error> {
        let chars: Vec<char> = input.chars().collect();
        let mut children = Vec::new();
        let mut cursor = 0usize;

        while cursor < chars.len() {
            while cursor < chars.len()
                && (chars[cursor].is_whitespace() || chars[cursor] == ',')
            {
                cursor += 1;
            }
            if cursor == chars.len() {
                break;
            }
            if chars[cursor] != '(' {
                return Err(crate::Error::InvalidConfig(format!(
                    "expected '(' at position {cursor} in: {input}"
                )));
            }

            let start = cursor;
            let mut depth = 0i32;
            while cursor < chars.len() {
                match chars[cursor] {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            cursor += 1;
                            break;
                        }
                    }
                    _ => {}
                }
                cursor += 1;
            }
            if depth != 0 {
                return Err(crate::Error::InvalidConfig(format!(
                    "unbalanced parentheses in: {input}"
                )));
            }

            let child: String = chars[start..cursor].iter().collect();
            children.push(Self::parse_child(
                &child,
                mmdb.clone(),
                geodata.clone(),
                providers,
            )?);
        }

        if children.is_empty() {
            return Err(crate::Error::InvalidConfig(
                "no sub-expressions found".to_string(),
            ));
        }
        Ok(children)
    }

    fn parse_child(
        expression: &str,
        mmdb: Option<MmdbLookup>,
        geodata: Option<GeoDataLookup>,
        providers: Option<&HashMap<String, ThreadSafeRuleProvider>>,
    ) -> Result<RuleExpression, crate::Error> {
        let expression = expression.trim();
        let inner = &expression[1..expression.len() - 1];
        let comma = inner.find(',').ok_or_else(|| {
            crate::Error::InvalidConfig(format!(
                "no comma found in expression: {expression}"
            ))
        })?;
        let rule_type = inner[..comma].trim();
        let rest = inner[comma + 1..].trim();

        if matches!(rule_type, "AND" | "OR" | "NOT") {
            return Self::parse_expression(
                rule_type, rest, mmdb, geodata, providers,
            );
        }

        let rule = RuleType::new(rule_type, rest, "", None)?;
        Ok(RuleExpression::Rule(map_rule_type(
            rule, mmdb, geodata, providers,
        )?))
    }
}

impl Display for CompositeRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} {} {}",
            self.target,
            self.operator.to_lowercase(),
            self.raw_expression
        )
    }
}

impl RuleMatcher for CompositeRule {
    fn target(&self) -> &str {
        &self.target
    }

    fn payload(&self) -> String {
        self.raw_expression.clone()
    }

    fn apply(&self, session: &Session) -> bool {
        self.expression.evaluate(session)
    }

    fn type_name(&self) -> &str {
        &self.operator
    }

    fn should_resolve_ip(&self) -> bool {
        self.expression.should_resolve_ip()
    }

    fn should_resolve_ip_for_session(&self, session: &Session) -> bool {
        self.expression.should_resolve_ip_for_session(session)
    }

    fn evaluate_for_route(
        &self,
        session: &Session,
        allow_ip_resolution: bool,
    ) -> Option<bool> {
        self.expression
            .evaluate_for_route(session, allow_ip_resolution)
    }

    fn evaluate_for_route_with_process(
        &self,
        session: &mut Session,
        allow_ip_resolution: bool,
        find_process: &mut dyn FnMut(&mut Session),
    ) -> Option<bool> {
        self.expression.evaluate_for_route_with_process(
            session,
            allow_ip_resolution,
            find_process,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{Network, SocksAddr};

    fn session(domain: &str, port: u16, network: Network) -> Session {
        Session {
            destination: SocksAddr::Domain(domain.to_string(), port),
            network,
            ..Default::default()
        }
    }

    fn rule(operator: &str, expression: &str) -> CompositeRule {
        CompositeRule::new(operator, expression, "PROXY", None, None, None).unwrap()
    }

    #[test]
    fn and_requires_every_child() {
        let rule = rule("AND", "((DOMAIN,example.com),(NETWORK,UDP))");
        assert!(rule.apply(&session("example.com", 53, Network::Udp)));
        assert!(!rule.apply(&session("example.com", 53, Network::Tcp)));
        assert!(!rule.apply(&session("other.com", 53, Network::Udp)));
        assert_eq!(rule.target(), "PROXY");
        assert_eq!(rule.type_name(), "AND");
    }

    #[test]
    fn or_accepts_any_child() {
        let rule = rule("OR", "((DOMAIN,example.com),(NETWORK,UDP))");
        assert!(rule.apply(&session("example.com", 443, Network::Tcp)));
        assert!(rule.apply(&session("other.com", 53, Network::Udp)));
        assert!(!rule.apply(&session("other.com", 443, Network::Tcp)));
    }

    #[test]
    fn not_inverts_one_child() {
        let rule = rule("NOT", "((DOMAIN,example.com))");
        assert!(rule.apply(&session("other.com", 443, Network::Tcp)));
        assert!(!rule.apply(&session("example.com", 443, Network::Tcp)));
    }

    #[test]
    fn not_rejects_multiple_children() {
        assert!(
            CompositeRule::new(
                "NOT",
                "((DOMAIN,example.com),(NETWORK,UDP))",
                "PROXY",
                None,
                None,
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn nested_and_with_or_matches_both_networks() {
        let rule = rule(
            "AND",
            "((DOMAIN,example.com),(OR,((NETWORK,UDP),(NETWORK,TCP))))",
        );
        assert!(rule.apply(&session("example.com", 53, Network::Udp)));
        assert!(rule.apply(&session("example.com", 443, Network::Tcp)));
        assert!(!rule.apply(&session("other.com", 53, Network::Udp)));
    }

    #[test]
    fn nested_or_with_and_keeps_pairing() {
        let rule = rule(
            "OR",
            "((AND,((DOMAIN,a.com),(NETWORK,UDP))),(AND,((DOMAIN,b.com),(NETWORK,TCP))))",
        );
        assert!(rule.apply(&session("a.com", 53, Network::Udp)));
        assert!(rule.apply(&session("b.com", 443, Network::Tcp)));
        assert!(!rule.apply(&session("a.com", 443, Network::Tcp)));
        assert!(!rule.apply(&session("b.com", 53, Network::Udp)));
    }

    #[test]
    fn nested_not_can_filter_network() {
        let rule = rule("AND", "((DOMAIN,example.com),(NOT,((NETWORK,TCP))))");
        assert!(rule.apply(&session("example.com", 53, Network::Udp)));
        assert!(!rule.apply(&session("example.com", 443, Network::Tcp)));
    }

    #[test]
    fn or_supports_more_than_two_children() {
        let rule = rule("OR", "((DOMAIN,a.com),(DOMAIN,b.com),(DOMAIN,c.com))");
        for domain in ["a.com", "b.com", "c.com"] {
            assert!(rule.apply(&session(domain, 443, Network::Tcp)));
        }
        assert!(!rule.apply(&session("d.com", 443, Network::Tcp)));
    }

    #[test]
    fn destination_port_works_as_composite_leaf() {
        let rule = rule("AND", "((DST-PORT,443),(NETWORK,TCP))");
        assert!(rule.apply(&session("example.com", 443, Network::Tcp)));
        assert!(!rule.apply(&session("example.com", 80, Network::Tcp)));
        assert!(!rule.apply(&session("example.com", 443, Network::Udp)));
    }

    #[test]
    fn process_rules_work_as_composite_leaves() {
        let mut process_session = session("example.com", 443, Network::Tcp);
        process_session.process_name =
            Some("C:\\Games\\Steam\\steam.exe".to_string());

        let name = rule("AND", "((PROCESS-NAME,steam.exe),(NETWORK,TCP))");
        assert!(!name.apply(&process_session));
        process_session.process_name = Some("steam.exe".to_string());
        assert!(name.apply(&process_session));

        process_session.process_name =
            Some("C:\\Games\\Steam\\steam.exe".to_string());
        let path = rule("AND", "((PROCESS-PATH,Games\\Steam),(NETWORK,TCP))");
        assert!(path.apply(&process_session));
    }

    #[test]
    fn composite_process_lookup_respects_short_circuiting() {
        let process = rule("OR", "((DOMAIN,example.com),(PROCESS-NAME,browser))");
        let mut session = session("example.com", 443, Network::Tcp);
        let lookups = std::sync::atomic::AtomicUsize::new(0);
        let mut find_process = |_sess: &mut Session| {
            lookups.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        };

        assert_eq!(
            process.evaluate_for_route_with_process(
                &mut session,
                false,
                &mut find_process,
            ),
            Some(true)
        );
        assert_eq!(lookups.load(std::sync::atomic::Ordering::SeqCst), 0);

        let process_first =
            rule("OR", "((PROCESS-NAME,browser),(DOMAIN,example.com))");
        assert_eq!(
            process_first.evaluate_for_route_with_process(
                &mut session,
                false,
                &mut find_process,
            ),
            Some(true)
        );
        assert_eq!(lookups.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn source_cidr_and_domain_regex_work_as_leaves() {
        let mut source_session = session("example.com", 443, Network::Tcp);
        source_session.source = "192.168.1.20:50000".parse().unwrap();
        let source = rule("AND", "((SRC-IP-CIDR,192.168.1.0/24),(NETWORK,TCP))");
        assert!(source.apply(&source_session));
        source_session.source = "10.0.0.20:50000".parse().unwrap();
        assert!(!source.apply(&source_session));

        let regex = rule(
            "AND",
            r"((DOMAIN-REGEX,^api[0-9]+\.example\.com$),(NETWORK,TCP))",
        );
        assert!(regex.apply(&session("api12.example.com", 443, Network::Tcp)));
        assert!(!regex.apply(&session("www.example.com", 443, Network::Tcp)));
    }

    #[test]
    fn domain_suffix_and_keyword_work_as_leaves() {
        let suffix = rule("AND", "((DOMAIN-SUFFIX,example.com),(NETWORK,TCP))");
        assert!(suffix.apply(&session("api.example.com", 443, Network::Tcp)));
        assert!(!suffix.apply(&session("api.example.com", 53, Network::Udp)));

        let keyword =
            rule("OR", "((DOMAIN-KEYWORD,google),(DOMAIN-KEYWORD,youtube))");
        assert!(keyword.apply(&session("www.google.com", 443, Network::Tcp)));
        assert!(keyword.apply(&session("m.youtube.com", 443, Network::Tcp)));
        assert!(!keyword.apply(&session("example.com", 443, Network::Tcp)));
    }

    #[test]
    fn rejects_missing_or_unbalanced_parentheses() {
        for expression in [
            "(DOMAIN,example.com),(NETWORK,UDP)",
            "((DOMAIN,example.com),(NETWORK,UDP)",
            "((DOMAIN,example.com)),(NETWORK,UDP)))",
        ] {
            assert!(
                CompositeRule::new("AND", expression, "PROXY", None, None, None,)
                    .is_err()
            );
        }
    }

    #[test]
    fn rejects_unknown_operator_and_empty_expression() {
        assert!(
            CompositeRule::new(
                "XOR",
                "((DOMAIN,example.com))",
                "PROXY",
                None,
                None,
                None,
            )
            .is_err()
        );
        assert!(CompositeRule::new("AND", "()", "PROXY", None, None, None).is_err());
    }

    #[test]
    fn payload_and_display_preserve_expression() {
        let expression = "((DOMAIN,example.com),(NETWORK,UDP))";
        let rule = rule("AND", expression);
        assert_eq!(rule.payload(), expression);
        assert!(rule.to_string().contains("PROXY"));
        assert!(rule.to_string().contains("and"));
    }

    #[test]
    fn deeply_nested_expression_matches_expected_pairs() {
        let rule = rule(
            "OR",
            "((AND,((DOMAIN,a.com),(NETWORK,TCP))),(AND,((DOMAIN,b.com),(NETWORK,UDP))))",
        );
        assert!(rule.apply(&session("a.com", 443, Network::Tcp)));
        assert!(rule.apply(&session("b.com", 53, Network::Udp)));
        assert!(!rule.apply(&session("a.com", 53, Network::Udp)));
        assert!(!rule.apply(&session("b.com", 443, Network::Tcp)));
    }

    #[test]
    fn ip_resolution_respects_composite_short_circuiting() {
        let and = rule("AND", "((NETWORK,TCP),(IP-CIDR,192.0.2.0/24))");
        assert!(and.should_resolve_ip());
        assert!(!and.should_resolve_ip_for_session(&session(
            "example.com",
            443,
            Network::Udp,
        )));
        assert!(and.should_resolve_ip_for_session(&session(
            "example.com",
            443,
            Network::Tcp,
        )));

        let or = rule("OR", "((DOMAIN,example.com),(IP-CIDR,192.0.2.0/24))");
        assert!(!or.should_resolve_ip_for_session(&session(
            "example.com",
            443,
            Network::Tcp,
        )));
        assert!(or.should_resolve_ip_for_session(&session(
            "other.example",
            443,
            Network::Tcp,
        )));
    }
}
