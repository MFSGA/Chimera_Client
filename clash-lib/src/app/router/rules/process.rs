use crate::{app::router::rules::RuleMatcher, session::Session};

pub struct ProcessRule {
    pub value: String,
    pub target: String,
    pub name_only: bool,
}

impl std::fmt::Display for ProcessRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} process {}", self.target, self.value)
    }
}

impl RuleMatcher for ProcessRule {
    fn target(&self) -> &str {
        &self.target
    }

    fn payload(&self) -> String {
        self.value.clone()
    }

    fn apply(&self, session: &Session) -> bool {
        session.process_name.as_deref().is_some_and(|process| {
            if self.name_only {
                process == self.value
            } else {
                process.contains(&self.value)
            }
        })
    }

    fn type_name(&self) -> &str {
        if self.name_only {
            "ProcessName"
        } else {
            "ProcessPath"
        }
    }

    fn evaluate_for_route_with_process(
        &self,
        sess: &mut Session,
        allow_ip_resolution: bool,
        find_process: &mut dyn FnMut(&mut Session),
    ) -> Option<bool> {
        find_process(sess);
        self.evaluate_for_route(sess, allow_ip_resolution)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(process: Option<&str>) -> Session {
        Session {
            process_name: process.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn name_matching_is_exact() {
        let rule = ProcessRule {
            value: "steam.exe".to_string(),
            target: "GAME".to_string(),
            name_only: true,
        };
        assert!(rule.apply(&session(Some("steam.exe"))));
        assert!(!rule.apply(&session(Some("C:\\Games\\steam.exe"))));
        assert!(!rule.apply(&session(None)));
    }

    #[test]
    fn path_matching_uses_substring() {
        let rule = ProcessRule {
            value: "Games\\Steam".to_string(),
            target: "GAME".to_string(),
            name_only: false,
        };
        assert!(rule.apply(&session(Some("C:\\Games\\Steam\\steam.exe"))));
        assert!(!rule.apply(&session(Some("C:\\Windows\\notepad.exe"))));
    }

    #[test]
    fn process_rule_requests_attribution_when_evaluated() {
        let name = ProcessRule {
            value: "browser".to_string(),
            target: "PROXY".to_string(),
            name_only: true,
        };
        let path = ProcessRule {
            value: "/usr/bin/browser".to_string(),
            target: "PROXY".to_string(),
            name_only: false,
        };

        let mut name_session = session(None);
        let mut name_lookups = 0;
        let mut name_lookup = |sess: &mut Session| {
            name_lookups += 1;
            sess.process_name = Some("browser".to_string());
        };
        assert_eq!(
            name.evaluate_for_route_with_process(
                &mut name_session,
                false,
                &mut name_lookup,
            ),
            Some(true)
        );
        assert_eq!(name_lookups, 1);

        let mut path_session = session(None);
        let mut path_lookups = 0;
        let mut path_lookup = |sess: &mut Session| {
            path_lookups += 1;
            sess.process_name = Some("/usr/bin/browser".to_string());
        };
        assert_eq!(
            path.evaluate_for_route_with_process(
                &mut path_session,
                false,
                &mut path_lookup,
            ),
            Some(true)
        );
        assert_eq!(path_lookups, 1);
    }
}
