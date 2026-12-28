use std::sync::Arc;

use axum::{Json, Router, extract::State, routing::get};

use crate::app::{
    api::AppState,
    router::{RuleSnapshot, ThreadSafeRouter},
};

#[derive(Clone)]
struct RuleState {
    router: ThreadSafeRouter,
}

pub fn routes(router: ThreadSafeRouter) -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(get_rules))
        .with_state(RuleState { router })
}

#[derive(serde::Serialize)]
struct RulesResponse {
    rules: Vec<RuleSnapshot>,
}

async fn get_rules(State(state): State<RuleState>) -> Json<RulesResponse> {
    // Serialize the immutable router's snapshot directly. Keep the complete
    // original order (including duplicates and the tail after MATCH).
    Json(RulesResponse {
        rules: state.router.get_all_rules(),
    })
}
